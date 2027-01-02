/*
 * ChampSim Tracer offline tools: cst_visualize
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// cst_visualize draws how a characteristic of a trace evolves along its correct-path instruction
// count: one metric per chart, as an SVG or as the CSV of its series.  It reads the container
// through cst_reader.h, the one reading of the wire, as a stream: what it keeps is what its
// charts are made of, never the trace.  Several traces of one program are composed into one
// chart, weighted by their SimPoint weights, one trace at a time.
// PLAN 04 §4.2: "**`cst_visualize`** (new): the metrics of the golden's `visualizer.rst`."
// PLAN 03 §T11: "consume the container; they never run in-process"
// PLAN 01 §3.12: "Real traces reach hundreds of GiB. Size, decode cost and decode memory are
// judged the same way."

#include <getopt.h>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

#include "cst_reader.h"
#include "cst_visualize_metrics.h"

namespace {

using namespace viz;

// What a metric needs of the trace to say anything: the all-metrics pass leaves out a metric
// whose trace lacks it.
enum Gate { G_NONE, G_WP, G_PHYS, G_DEVIO };

struct MetricDef {
    const char *name;
    Gate gate;
};

const MetricDef METRICS[] = {
    {"branch_dir", G_NONE}, {"mem_pat", G_NONE}, {"gen_op", G_NONE}, {"gen_reg", G_NONE},
    {"branch_mpki", G_NONE}, {"btb_miss", G_NONE}, {"cache_miss", G_NONE},
    {"wp_insns", G_WP}, {"wp_memops", G_WP}, {"wp_divergence", G_WP}, {"dep_depth", G_NONE},
    {"ilp", G_NONE}, {"working_set", G_NONE}, {"bb_length", G_NONE},
    {"indirect_targets", G_NONE}, {"branch_entropy", G_NONE}, {"reuse_distance", G_NONE},
    {"user_kernel", G_NONE}, {"fault_rate", G_NONE}, {"thread_switch", G_NONE},
    {"asid_timeline", G_NONE}, {"devio_queue", G_DEVIO}, {"devio_latency", G_DEVIO},
    {"devio_lba", G_DEVIO}, {"wp_termination", G_WP}, {"ws_divergence", G_PHYS},
    {"translation_churn", G_PHYS}, {"pagemap", G_PHYS},
};

const MetricDef *find_metric(const std::string &name)
{
    for (const MetricDef &m : METRICS) {
        if (name == m.name) {
            return &m;
        }
    }
    return nullptr;
}

bool gated_in(const MetricDef &m, const TraceInfo &ti)
{
    switch (m.gate) {
    case G_WP:
        return ti.wp;
    case G_PHYS:
        return ti.phys;
    case G_DEVIO:
        return ti.devio;
    default:
        return true;
    }
}

std::unique_ptr<Metric> make_simple(const std::string &n, Bins &b, const TraceInfo &ti,
                                    const Opts &o)
{
    if (n == "branch_dir") {
        return std::make_unique<BranchDir>(b, ti, o);
    } else if (n == "mem_pat") {
        return std::make_unique<MemPat>(b, ti, o);
    } else if (n == "gen_op") {
        return std::make_unique<GenOp>(b, ti, o);
    } else if (n == "gen_reg") {
        return std::make_unique<GenReg>(b, ti, o);
    } else if (n == "branch_mpki") {
        return std::make_unique<BranchMpki>(b, ti, o);
    } else if (n == "btb_miss") {
        return std::make_unique<BtbMiss>(b, ti, o);
    } else if (n == "cache_miss") {
        return std::make_unique<CacheMiss>(b, ti, o);
    } else if (n == "wp_insns" || n == "wp_memops") {
        return std::make_unique<WpWaste>(b, ti, o, n == "wp_memops");
    } else if (n == "wp_divergence") {
        return std::make_unique<WpDivergence>(b, ti, o);
    } else if (n == "dep_depth" || n == "ilp") {
        return std::make_unique<Dataflow>(b, ti, o, n == "ilp");
    } else if (n == "working_set") {
        return std::make_unique<WorkingSet>(b, ti, o);
    } else if (n == "bb_length") {
        return std::make_unique<BbLength>(b, ti, o);
    } else if (n == "indirect_targets") {
        return std::make_unique<IndirectTargets>(b, ti, o);
    } else if (n == "branch_entropy") {
        return std::make_unique<BranchEntropy>(b, ti, o);
    } else if (n == "reuse_distance") {
        return std::make_unique<ReuseDistance>(b, ti, o);
    }
    return nullptr;
}

std::unique_ptr<Metric> make_metric(const std::string &n, Bins &b, const TraceInfo &ti,
                                    const Opts &o)
{
    if (auto m = make_simple(n, b, ti, o)) {
        return m;
    } else if (n == "user_kernel") {
        return std::make_unique<UserKernel>(b, ti, o);
    } else if (n == "fault_rate") {
        return std::make_unique<FaultRate>(b, ti, o);
    } else if (n == "thread_switch") {
        return std::make_unique<ThreadSwitch>(b, ti, o);
    } else if (n == "asid_timeline") {
        return std::make_unique<AsidTimeline>(b, ti, o);
    } else if (n == "devio_queue") {
        return std::make_unique<DevioQueue>(b, ti, o);
    } else if (n == "devio_latency") {
        return std::make_unique<DevioLatency>(b, ti, o);
    } else if (n == "devio_lba") {
        return std::make_unique<DevioLba>(b, ti, o);
    } else if (n == "wp_termination") {
        return std::make_unique<WpTermination>(b, ti, o);
    } else if (n == "ws_divergence") {
        return std::make_unique<WsDivergence>(b, ti, o);
    } else if (n == "translation_churn") {
        return std::make_unique<TranslationChurn>(b, ti, o);
    } else if (n == "pagemap") {
        return std::make_unique<Pagemap>(b, ti, o);
    }
    return nullptr;
}

// --- the walk of one trace --------------------------------------------------------------------

// One chart or canvas of one trace, as its metric left it.
struct Result {
    std::string metric;
    bool grid = false;
    Chart chart;
    Grid canvas;
};

// The position is the running sum of the correct-path entries' executed ranges.
// PLAN format §4.2a: "The instruction count an entry contributes to the trace is ``bb_stop -
// bb_start``, not ``num_insns``."
class Driver final : public cst::Visitor {
public:
    // `post_warmup`: the axis starts at the trace's warmup boundary (aggregate mode).
    Driver(std::vector<std::string> names, const Opts &o, size_t bins, bool post_warmup, bool all)
        : names_(std::move(names)), o_(o), bins_(bins), post_warmup_(post_warmup), all_(all) {}

    void header(const cst::Header &h) override
    {
        info_ = make_info(h);
        if (post_warmup_) {
            bins_.origin(h.warmup_end_trace_insn_idx);
        }
    }

    void dictionary(const std::map<uint64_t, cst::Tmpl> &d) override
    {
        info_.dict = &d;
        for (const std::string &n : names_) {
            if (all_ && !gated_in(*find_metric(n), info_)) {
                continue;
            }
            made_.push_back(n);
            metrics_.push_back(make_metric(n, bins_, info_, o_));
        }
    }

    void thread(uint64_t id) override
    {
        for (auto &m : metrics_) {
            m->thread(id, pos_);
        }
    }

    void devio_start(const cst::Devio &d) override
    {
        for (auto &m : metrics_) {
            m->devio_start(d, pos_);
        }
    }

    void devio_stop(uint64_t id) override
    {
        for (auto &m : metrics_) {
            m->devio_stop(id, pos_);
        }
    }

    void entry(const cst::EntryView &e) override
    {
        Blk cp = decompose(e.cp);
        std::vector<Blk> wp;
        for (const cst::BlockView &b : e.wp) {
            wp.push_back(decompose(b));
        }
        Step s{e, cp, wp, pos_};
        for (auto &m : metrics_) {
            m->entry(s);
        }
        pos_ += cp.n();
    }

    void end(uint64_t) override
    {
        for (auto &m : metrics_) {
            m->finish(pos_);
        }
    }

    std::vector<Result> results(const std::string &label, double weight);

    const TraceInfo &info() const { return info_; }

private:
    std::vector<std::string> names_;
    const Opts &o_;
    Bins bins_;
    bool post_warmup_;
    bool all_;
    TraceInfo info_;
    std::vector<std::string> made_;
    std::vector<std::unique_ptr<Metric>> metrics_;
    uint64_t pos_ = 0;
};

// The warmup boundary is drawn where the trace placed one.
// PLAN format §Step2: "Sentinel ULEB-encoded `UINT64_MAX` = no boundary was placed in this
// segment, and every record in it is warmup."
std::vector<Result> Driver::results(const std::string &label, double weight)
{
    size_t n = bins_.count(pos_);
    Segment seg;
    seg.label = label;
    seg.ins0 = bins_.origin();
    seg.ins1 = std::max(pos_, bins_.origin());
    seg.width = bins_.width();
    seg.n = n;
    seg.weight = weight;
    std::vector<Result> out;
    for (size_t i = 0; i < metrics_.size(); i++) {
        Result r;
        r.metric = made_[i];
        r.grid = metrics_[i]->grid();
        if (r.grid) {
            r.canvas = metrics_[i]->canvas(seg);
            r.canvas.metric = made_[i];
        } else {
            r.chart = metrics_[i]->chart(n);
            r.chart.metric = made_[i];
            r.chart.segs = {seg};
            uint64_t w = info_.h->warmup_end_trace_insn_idx;
            r.chart.has_warmup = !post_warmup_ && w != UINT64_MAX && w > 0;
            r.chart.warmup = w;
        }
        out.push_back(std::move(r));
    }
    return out;
}

// --- options ----------------------------------------------------------------------------------

struct Args {
    std::string metric;
    std::string out;
    bool csv = false;
    bool aggregate = false;
    std::string name;
    std::vector<double> weights;
    size_t bins = 200;
    Look look;
    Opts opts;
    std::vector<std::string> traces;
};

[[noreturn]] void usage(const char *why)
{
    if (why) {
        std::fprintf(stderr, "cst_visualize: %s\n", why);
    }
    std::fputs("usage: cst_visualize -m METRIC|all [-o OUT] [--csv] [--bins N] [--width W]\n"
               "         [--height H] [--title T] [--history L,..] [--pht-bits B]\n"
               "         [--btb-entries N,..] [--cache-block-size B] [--cache-sets S]\n"
               "         [--cache-assoc A,..] [--cache-policy lru|fifo|random] [--ws-window N]\n"
               "         [--rob-size N] [--top-k N] [--warmup-bins N] [--hist-tail-pct P]\n"
               "         [--aggregate] [--weights W,..] [--name NAME] TRACE.cst...\n"
               "metrics:", stderr);
    for (const MetricDef &m : METRICS) {
        std::fprintf(stderr, " %s", m.name);
    }
    std::fputc('\n', stderr);
    std::exit(2);
}

uint64_t number(const char *s)
{
    char *end = nullptr;
    errno = 0;
    unsigned long long v = std::strtoull(s, &end, 10);
    if (!*s || *end || errno || s[0] == '-') {
        usage((std::string("not a number: ") + s).c_str());
    }
    return v;
}

template <class T>
std::vector<T> list(const char *s, T (*conv)(const char *))
{
    std::vector<T> out;
    std::string text(s);
    size_t at = 0;
    while (at <= text.size()) {
        size_t comma = text.find(',', at);
        std::string item = text.substr(at, comma == std::string::npos ? std::string::npos
                                                                      : comma - at);
        out.push_back(conv(item.c_str()));
        if (comma == std::string::npos) {
            break;
        }
        at = comma + 1;
    }
    return out;
}

unsigned as_unsigned(const char *s)
{
    uint64_t v = number(s);
    if (v > 1u << 30) {
        usage((std::string("too large: ") + s).c_str());
    }
    return (unsigned)v;
}

double as_double(const char *s)
{
    char *end = nullptr;
    double v = std::strtod(s, &end);
    if (!*s || *end || !(v >= 0)) {
        usage((std::string("not a non-negative number: ") + s).c_str());
    }
    return v;
}

enum LongOpt {
    O_CSV = 256, O_BINS, O_WIDTH, O_HEIGHT, O_TITLE, O_HISTORY, O_PHT, O_BTB, O_BLOCK, O_SETS,
    O_ASSOC, O_POLICY, O_WS, O_ROB, O_TOPK, O_WARM, O_TAIL, O_AGG, O_WEIGHTS, O_NAME
};

const struct option LONG_OPTS[] = {
    {"metric", required_argument, nullptr, 'm'}, {"output", required_argument, nullptr, 'o'},
    {"csv", no_argument, nullptr, O_CSV}, {"bins", required_argument, nullptr, O_BINS},
    {"width", required_argument, nullptr, O_WIDTH},
    {"height", required_argument, nullptr, O_HEIGHT},
    {"title", required_argument, nullptr, O_TITLE},
    {"history", required_argument, nullptr, O_HISTORY},
    {"pht-bits", required_argument, nullptr, O_PHT},
    {"btb-entries", required_argument, nullptr, O_BTB},
    {"cache-block-size", required_argument, nullptr, O_BLOCK},
    {"cache-sets", required_argument, nullptr, O_SETS},
    {"cache-assoc", required_argument, nullptr, O_ASSOC},
    {"cache-policy", required_argument, nullptr, O_POLICY},
    {"ws-window", required_argument, nullptr, O_WS},
    {"rob-size", required_argument, nullptr, O_ROB},
    {"top-k", required_argument, nullptr, O_TOPK},
    {"warmup-bins", required_argument, nullptr, O_WARM},
    {"hist-tail-pct", required_argument, nullptr, O_TAIL},
    {"aggregate", no_argument, nullptr, O_AGG}, {"weights", required_argument, nullptr, O_WEIGHTS},
    {"name", required_argument, nullptr, O_NAME}, {nullptr, 0, nullptr, 0},
};

Policy policy(const char *s)
{
    std::string p(s);
    if (p == "lru") {
        return Policy::LRU;
    } else if (p == "fifo") {
        return Policy::FIFO;
    } else if (p == "random") {
        return Policy::RANDOM;
    }
    usage("--cache-policy is lru, fifo or random");
}

// The options that set a model's parameters.
bool model_option(int c, Args &a)
{
    switch (c) {
    case O_HISTORY:
        a.opts.history = list<unsigned>(optarg, as_unsigned);
        return true;
    case O_PHT:
        a.opts.pht_bits = std::min(as_unsigned(optarg), 28u);
        return true;
    case O_BTB:
        a.opts.btb = list<unsigned>(optarg, as_unsigned);
        return true;
    case O_BLOCK:
        a.opts.block = std::max(as_unsigned(optarg), 1u);
        return true;
    case O_SETS:
        a.opts.sets = std::max(as_unsigned(optarg), 1u);
        return true;
    case O_ASSOC:
        a.opts.assoc = list<unsigned>(optarg, as_unsigned);
        return true;
    case O_POLICY:
        a.opts.policy = policy(optarg);
        return true;
    case O_WS:
        a.opts.ws_window = std::max<uint64_t>(number(optarg), 1);
        return true;
    case O_ROB:
        a.opts.rob = std::max(as_unsigned(optarg), 1u);
        return true;
    case O_TOPK:
        a.opts.top_k = std::max(as_unsigned(optarg), 1u);
        return true;
    default:
        return false;
    }
}

// The options that shape the output.
bool look_option(int c, Args &a)
{
    switch (c) {
    case 'm':
        a.metric = optarg;
        return true;
    case 'o':
        a.out = optarg;
        return true;
    case O_CSV:
        a.csv = true;
        return true;
    case O_BINS:
        a.bins = std::max<size_t>(as_unsigned(optarg), 2);
        return true;
    case O_WIDTH:
        a.look.width = (int)std::max(as_unsigned(optarg), 320u);
        return true;
    case O_HEIGHT:
        a.look.height = (int)std::max(as_unsigned(optarg), 240u);
        return true;
    case O_TITLE:
        a.look.title = optarg;
        return true;
    case O_WARM:
        a.look.warmup_bins = as_unsigned(optarg);
        return true;
    case O_TAIL:
        a.look.tail_pct = as_double(optarg);
        return true;
    default:
        return false;
    }
}

Args parse(int argc, char **argv)
{
    Args a;
    int c;
    while ((c = getopt_long(argc, argv, "m:o:", LONG_OPTS, nullptr)) != -1) {
        if (model_option(c, a) || look_option(c, a)) {
            continue;
        }
        switch (c) {
        case O_AGG:
            a.aggregate = true;
            break;
        case O_WEIGHTS:
            a.weights = list<double>(optarg, as_double);
            break;
        case O_NAME:
            a.name = optarg;
            break;
        default:
            usage(nullptr);
        }
    }
    for (int i = optind; i < argc; i++) {
        a.traces.push_back(argv[i]);
    }
    if (a.metric.empty() || a.traces.empty()) {
        usage("a metric and at least one trace are required");
    }
    if (a.metric != "all" && !find_metric(a.metric)) {
        usage(("no metric is called " + a.metric).c_str());
    }
    if (a.metric == "all" && a.out.empty()) {
        usage("-m all writes one file per metric into the directory -o names");
    }
    a.aggregate |= a.traces.size() > 1;
    return a;
}

// --- output -----------------------------------------------------------------------------------

bool write_file(const std::string &path, const std::string &text)
{
    FILE *f = path.empty() || path == "-" ? stdout : std::fopen(path.c_str(), "w");
    if (!f) {
        std::fprintf(stderr, "cst_visualize: cannot write %s: %s\n", path.c_str(),
                     std::strerror(errno));
        return false;
    }
    bool ok = std::fwrite(text.data(), 1, text.size(), f) == text.size();
    ok = (f == stdout ? std::fflush(f) : std::fclose(f)) == 0 && ok;
    if (!ok) {
        std::fprintf(stderr, "cst_visualize: write error on %s\n", path.c_str());
    }
    return ok;
}

// Fold what is folded once the chart is whole, then draw it.
std::string render(Result &r, const Args &a)
{
    if (r.grid) {
        return svg_grid(r.canvas, a.look);
    }
    for (Pane &p : r.chart.panes) {
        fold_top_k(p, r.chart.segs);
        fold_tail(p, a.look.tail_pct);
    }
    if (r.chart.xlabel.empty()) {
        r.chart.xlabel = "trace position (correct-path instructions)";
    }
    return a.csv ? csv_chart(r.chart) : svg_chart(r.chart, a.look);
}

std::string out_path(const Args &a, const std::string &metric)
{
    if (a.metric != "all") {
        return a.out;
    }
    return a.out + "/" + metric + (a.csv ? ".csv" : ".svg");
}

bool emit(std::vector<Result> &rs, const Args &a)
{
    bool ok = true;
    for (Result &r : rs) {
        if (r.grid && a.csv) {
            std::fprintf(stderr, "cst_visualize: %s is a canvas; --csv does not apply to it%s\n",
                         r.metric.c_str(), a.metric == "all" ? ", left out" : "");
            ok = a.metric == "all" && ok;
            continue;
        }
        ok = write_file(out_path(a, r.metric), render(r, a)) && ok;
    }
    return ok;
}

std::vector<std::string> wanted(const Args &a)
{
    std::vector<std::string> names;
    for (const MetricDef &m : METRICS) {
        if (a.metric == "all" || a.metric == m.name) {
            names.push_back(m.name);
        }
    }
    return names;
}

std::string base_name(const std::string &path)
{
    size_t slash = path.find_last_of('/');
    std::string b = slash == std::string::npos ? path : path.substr(slash + 1);
    return b.size() > 4 && b.compare(b.size() - 4, 4, ".cst") == 0 ? b.substr(0, b.size() - 4)
                                                                    : b;
}

int run_single(const Args &a)
{
    Driver d(wanted(a), a.opts, a.bins, false, a.metric == "all");
    cst::Reader reader(a.traces[0], d, false);
    reader.run();
    std::vector<Result> rs = d.results(base_name(a.traces[0]), 1.0);
    for (Result &r : rs) {
        r.chart.title = (a.name.empty() ? base_name(a.traces[0]) : a.name) + ": " + r.chart.title;
        r.canvas.title = (a.name.empty() ? base_name(a.traces[0]) : a.name) + ": " +
                         r.canvas.title;
    }
    return emit(rs, a) ? 0 : 2;
}

// --- aggregate mode ---------------------------------------------------------------------------

// What the composition needs of each trace before its body is read.
struct Sample {
    std::string path;
    std::string label;
    uint64_t start = 0;
    uint64_t warmup_end = 0;
    double weight = 0;
};

class HeaderOnly final : public cst::Visitor {
public:
    void header(const cst::Header &h) override { h_ = h; }
    cst::Header h_;
};

// The traces in program order, each with its weight: its header's, the command line's, or an
// even split when none is given.
// PLAN 02 §8.3: "One pass over a schedule produces one stand-alone, self-contained trace per
// region"
std::vector<Sample> samples(const Args &a)
{
    std::vector<Sample> s;
    double total = 0;
    for (size_t i = 0; i < a.traces.size(); i++) {
        HeaderOnly h;
        cst::Reader reader(a.traces[i], h, true);
        reader.run();
        Sample x{a.traces[i], base_name(a.traces[i]), h.h_.start_insn,
                 h.h_.warmup_end_trace_insn_idx, h.h_.simpoint_weight};
        if (!a.weights.empty()) {
            x.weight = i < a.weights.size() ? a.weights[i] : 0.0;
        }
        total += x.weight;
        s.push_back(x);
    }
    for (Sample &x : s) {
        x.weight = total > 0 ? x.weight / total : 1.0 / (double)s.size();
    }
    std::stable_sort(s.begin(), s.end(), [](const Sample &l, const Sample &r) {
        return l.start < r.start;
    });
    return s;
}

// Line `label` of a pane, made when absent: zeros for a stacked layer, gaps for a line.
Line &line_of(Pane &p, const Line &like, size_t before)
{
    for (Line &l : p.lines) {
        if (l.label == like.label) {
            return l;
        }
    }
    double fill = p.kind == Kind::STACKED ? 0.0 : NAN;
    p.lines.push_back(Line{like.label, like.color, std::vector<double>(before, fill), like.right});
    return p.lines.back();
}

// Append one trace's time-series pane to the composed one, as its segment.
void append_series(Pane &into, const Pane &from, size_t before, size_t n)
{
    for (const Line &l : from.lines) {
        Line &t = line_of(into, l, before);
        t.y.resize(before, into.kind == Kind::STACKED ? 0.0 : NAN);
        t.y.insert(t.y.end(), l.y.begin(), l.y.begin() + (long)std::min(n, l.y.size()));
    }
    for (Line &t : into.lines) {
        t.y.resize(before + n, into.kind == Kind::STACKED ? 0.0 : NAN);
    }
}

// Add one trace's histogram, normalised and scaled by its weight, as a layer of its own.
void append_bars(Pane &into, const Pane &from, const Sample &s, size_t k)
{
    double total = 0;
    for (const Line &l : from.lines) {
        for (double v : l.y) {
            total += v;
        }
    }
    std::map<double, double> by_key;
    for (const Line &l : from.lines) {
        for (size_t c = 0; c < from.cats.size() && c < l.y.size(); c++) {
            by_key[from.cats[c].first] += total > 0 ? s.weight * l.y[c] / total : 0.0;
        }
    }
    std::map<double, std::string> cats(into.cats.begin(), into.cats.end());
    cats.insert(from.cats.begin(), from.cats.end());
    std::vector<std::pair<double, std::string>> merged(cats.begin(), cats.end());
    for (Line &l : into.lines) {
        std::vector<double> y(merged.size(), 0.0);
        for (size_t c = 0; c < into.cats.size() && c < l.y.size(); c++) {
            y[(size_t)(std::lower_bound(merged.begin(), merged.end(), into.cats[c]) -
                       merged.begin())] = l.y[c];
        }
        l.y = y;
    }
    Line mine{s.label, palette(k), std::vector<double>(merged.size(), 0.0), false};
    for (size_t c = 0; c < merged.size(); c++) {
        mine.y[c] = by_key.count(merged[c].first) ? by_key[merged[c].first] : 0.0;
    }
    into.cats = merged;
    into.lines.push_back(mine);
}

// Lay one trace's chart into the composition: a segment as wide as its weight.
void compose(Chart &into, const Chart &one, const Sample &s, size_t k)
{
    if (into.panes.empty()) {
        into.panes = one.panes;
        for (Pane &p : into.panes) {
            p.lines.clear();
            p.cats.clear();
        }
        into.title = one.title;
        into.xlabel = one.xlabel;
        into.metric = one.metric;
    }
    Segment seg = one.segs.at(0);
    size_t before = 0;
    for (const Segment &x : into.segs) {
        before += x.n;
    }
    seg.x0 = into.segs.empty() ? 0.0 : into.segs.back().x1;
    seg.x1 = seg.x0 + s.weight;
    for (size_t i = 0; i < into.panes.size() && i < one.panes.size(); i++) {
        if (into.panes[i].kind == Kind::BARS) {
            append_bars(into.panes[i], one.panes[i], s, k);
        } else {
            append_series(into.panes[i], one.panes[i], before, seg.n);
        }
    }
    into.segs.push_back(seg);
}

// A canvas is one trace's view and has no composition: it is named as left out when it was
// asked for by name, or when a trace of the aggregate would have had it.
// PLAN format §2: "``CST_FLAG_PHYSADDR`` — ``CST_FID_*_PPAGE`` families may appear"
void left_out(std::vector<std::string> &grids, const Args &a, const TraceInfo &ti)
{
    for (auto it = grids.begin(); it != grids.end();) {
        if (a.metric == "all" && !gated_in(*find_metric(*it), ti)) {
            ++it;
            continue;
        }
        std::fprintf(stderr, "cst_visualize: %s is a per-trace view, left out of the "
                     "aggregate\n", it->c_str());
        it = grids.erase(it);
    }
}

// Each trace is walked alone, at a resolution in proportion to its weight, and only its
// post-warmup region is drawn; what is kept between traces is their charts.
// PLAN format §Step2: "The fraction of whole-program execution this segment represents, so a
// consumer can rebuild a whole-program metric as the weighted sum over the per-simpoint traces."
int run_aggregate(const Args &a)
{
    std::vector<Sample> ss = samples(a);
    std::vector<std::string> names;
    std::vector<std::string> grids;
    for (const std::string &n : wanted(a)) {
        (n == "pagemap" || n == "devio_lba" ? grids : names).push_back(n);
    }
    if (names.empty()) {
        left_out(grids, a, TraceInfo());
        return 2;
    }
    std::map<std::string, Result> composed;
    for (size_t k = 0; k < ss.size(); k++) {
        const Sample &s = ss[k];
        if (s.warmup_end == UINT64_MAX) {
            std::fprintf(stderr, "cst_visualize: %s placed no warmup boundary: every record is "
                         "warmup, and nothing of it is drawn\n", s.path.c_str());
        }
        size_t bins = std::max<size_t>(4, (size_t)std::llround((double)a.bins * s.weight));
        Driver d(names, a.opts, bins, true, a.metric == "all");
        cst::Reader reader(s.path, d, false);
        reader.run();
        left_out(grids, a, d.info());
        for (Result &r : d.results(s.label, s.weight)) {
            Result &c = composed[r.metric];
            c.metric = r.metric;
            compose(c.chart, r.chart, s, k);
        }
    }
    std::vector<Result> rs;
    for (const std::string &n : names) {
        if (composed.count(n)) {
            rs.push_back(composed[n]);
            rs.back().chart.title = (a.name.empty() ? "aggregate" : a.name) + ": " +
                                    rs.back().chart.title;
        }
    }
    return emit(rs, a) ? 0 : 2;
}

} // namespace

// Exit 0 when every chart was written, 1 when a trace is malformed (cst_reader.h rejects it with
// its cause), 2 on usage or I/O.
int main(int argc, char **argv)
{
    cst::tool_name() = "cst_visualize";
    std::signal(SIGPIPE, SIG_IGN);
    Args a = parse(argc, argv);
    return a.aggregate ? run_aggregate(a) : run_single(a);
}
