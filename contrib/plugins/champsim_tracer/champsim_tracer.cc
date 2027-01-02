/*
 * PLAN 04 §1.1: "`qemu_plugin_install`, option parsing, install refusals, callback
 * registration, the per-vCPU table"
 *
 * ChampSim Tracer: the plugin entry
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// This file is where QEMU meets the plugin.  It turns the plugin's arguments into Options,
// refuses a configuration that cannot produce a trace before the first vCPU runs, holds the
// state every part shares, and registers the parts' callbacks.
// PLAN 04 §2.8: "`qemu_plugin_install`, `qemu_plugin_bool_parse`, `qemu_plugin_outs`,
// `qemu_plugin_num_vcpus`"
//
// A part's callbacks are registered here by the commit that lands the part, so the module
// never names an entry point the emulator it is loaded into does not yet define.  At the base
// that is the vCPU's init callback alone.
// PLAN 04 §7: "the plugin's files compile to `libchampsim_tracer.so` with `qemu_plugin_install`
// parsing options and refusing as §3.1"

#include <algorithm>
#include <atomic>
#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <limits>
#include <mutex>
#include <string>
#include <vector>

#include "champsim_tracer_common.h"
#include "champsim_tracer_marker.h"
#include "champsim_tracer_window.h"

// The interface version the plugin was built against, which QEMU checks when it loads it.
QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

namespace champsim_tracer {

namespace {

// The per-vCPU table: one `Vcpu *` per vCPU index, in chunks that are made as indexes are
// first used and never move, so a callback reads its vCPU's record with two loads and no call
// into the emulator.
// PLAN 03 §4: "Per-vCPU structures are touched only by their vCPU's thread."
constexpr unsigned VCPU_CHUNK_BITS = 10;
constexpr unsigned VCPU_CHUNKS = 1u << 12;
using VcpuSlot = std::atomic<Vcpu *>;
std::atomic<VcpuSlot *> vcpu_chunks[VCPU_CHUNKS];
std::mutex vcpu_chunks_lock;

// The slot of vCPU `vcpu`, its chunk made if it is the chunk's first.
VcpuSlot &vcpu_slot(unsigned int vcpu)
{
    assert((vcpu >> VCPU_CHUNK_BITS) < VCPU_CHUNKS);
    std::atomic<VcpuSlot *> &chunk = vcpu_chunks[vcpu >> VCPU_CHUNK_BITS];
    VcpuSlot *slots = chunk.load(std::memory_order_acquire);

    if (slots == nullptr) {
        std::lock_guard<std::mutex> hold(vcpu_chunks_lock);

        slots = chunk.load(std::memory_order_acquire);
        if (slots == nullptr) {
            slots = new VcpuSlot[1u << VCPU_CHUNK_BITS]();
            chunk.store(slots, std::memory_order_release);
        }
    }
    return slots[vcpu & ((1u << VCPU_CHUNK_BITS) - 1)];
}

// One `key=value` piece of the plugin's arguments or of a window's key list.
struct Arg {
    std::string key;
    std::string value;
};

Arg split(const std::string &text, const char *what)
{
    size_t equals = text.find('=');

    if (equals == std::string::npos || equals == 0) {
        refuse("%s `%s` is not key=value", what, text.c_str());
    }
    return { text.substr(0, equals), text.substr(equals + 1) };
}

// A count is decimal digits and nothing else.
// PLAN 04 §3.1: "An unknown key, a malformed value, a window key from another mode → refuse."
uint64_t count_of(const Arg &arg)
{
    bool digits = !arg.value.empty() && arg.value.size() <= 19 &&
                  arg.value.find_first_not_of("0123456789") == std::string::npos;

    if (!digits) {
        refuse("malformed value: %s=%s is not a count", arg.key.c_str(), arg.value.c_str());
    }
    return std::strtoull(arg.value.c_str(), nullptr, 10);
}

// A flag is 0 or 1, as reference.rst writes it, or a spelling QEMU's own parser takes: QEMU
// hands the plugin a bare `key` as `key=on`, which is not a form the plugin could refuse as
// bare.
// PLAN 04 §2.8: "`qemu_plugin_install`, `qemu_plugin_bool_parse`, `qemu_plugin_outs`,
// `qemu_plugin_num_vcpus`"
bool flag_of(const Arg &arg)
{
    bool value = false;

    if (arg.value == "0" || arg.value == "1") {
        return arg.value == "1";
    }
    if (!qemu_plugin_bool_parse(arg.key.c_str(), arg.value.c_str(), &value)) {
        refuse("malformed value: %s=%s is not 0 or 1", arg.key.c_str(), arg.value.c_str());
    }
    return value;
}

// A count no greater than `most`.
unsigned int small_of(const Arg &arg, unsigned int most)
{
    uint64_t value = count_of(arg);

    if (value > most) {
        refuse("malformed value: %s=%s is past %u", arg.key.c_str(), arg.value.c_str(), most);
    }
    return static_cast<unsigned int>(value);
}

// ---- trace_window ----

// The keys each window mode takes, as quickstart.rst "Segmentation" lists them.  A marker
// window also takes the keys that compose a SimPoint schedule onto it.
struct ModeKeys {
    const char *name;
    WindowMode mode;
    std::vector<std::string> keys;
};

const ModeKeys MODES[] = {
    { "icount", WindowMode::ICOUNT, { "start", "stop" } },
    { "simpoint", WindowMode::SIMPOINT, { "file", "interval", "warmup", "simulation" } },
    { "symbol", WindowMode::SYMBOL, { "name", "occurrence", "simulation" } },
    { "marker", WindowMode::MARKER, { "simulation", "policy", "simpoints", "interval", "warmup" } },
};

// PLAN 02 §8.1: "The user picks exactly one, as the golden's `quickstart` documents them, with
// the defaults and refusals stated there"
const ModeKeys &mode_of(const std::string &name)
{
    for (const ModeKeys &mode : MODES) {
        if (name == mode.name) {
            return mode;
        }
    }
    refuse("unknown window mode `%s`: trace_window takes icount, simpoint, symbol or marker",
           name.c_str());
}

// The count the window's `key` gives, or `fallback`, which is then written into the keys so
// that every later reader sees the value in force.
// PLAN 02 §8.6: "The user-facing surface is the golden's, as `quickstart` and `reference`
// document it, options and defaults alike"
uint64_t key_count(Window &window, const char *key, uint64_t fallback)
{
    auto found = window.keys.find(key);

    if (found == window.keys.end()) {
        window.keys[key] = std::to_string(fallback);
        return fallback;
    }
    return count_of({ std::string("trace_window ") + key, found->second });
}

void need_key(const Window &window, const char *mode, const char *key)
{
    auto found = window.keys.find(key);

    if (found == window.keys.end() || found->second.empty()) {
        refuse("trace_window=%s needs %s=", mode, key);
    }
}

void finish_icount(Window &window)
{
    window.start = key_count(window, "start", 0);
    window.stop = window.keys.count("stop") ? key_count(window, "stop", 0) : NO_STOP;
    if (window.stop <= window.start) {
        refuse("trace_window=icount: stop must be past start");
    }
}

void finish_simpoint(Window &window)
{
    need_key(window, "simpoint", "file");
    if (key_count(window, "interval", 100000000) == 0) {
        refuse("trace_window=simpoint: interval must be positive");
    }
    key_count(window, "warmup", 0);
    key_count(window, "simulation", 0);
}

void finish_symbol(Window &window)
{
    uint64_t simulation;

    need_key(window, "symbol", "name");
    if (key_count(window, "occurrence", 1) == 0) {
        refuse("trace_window=symbol: occurrence counts from 1");
    }
    simulation = key_count(window, "simulation", 0);
    window.stop = simulation ? simulation : NO_STOP;
}

// PLAN 04 §3.1: "system mode without `marker`; `icount`/`symbol`/bare `simpoint` under system
// mode; a composed schedule under user mode; `trace-all` with a schedule"
void finish_marker(Window &window)
{
    std::string policy = window.keys.emplace("policy", "latch").first->second;
    bool schedule = window.keys.count("simpoints") != 0;

    window.stop = key_count(window, "simulation", 1000000);
    if (window.stop == 0) {
        refuse("trace_window=marker: simulation must be positive");
    }
    if (policy != "latch" && policy != "trace-all") {
        refuse("trace_window=marker: policy is latch or trace-all, not `%s`", policy.c_str());
    }
    if (!schedule && (window.keys.count("interval") || window.keys.count("warmup"))) {
        refuse("trace_window=marker: interval= and warmup= position a schedule; give "
               "simpoints=<path> with them");
    }
    if (schedule && policy == "trace-all") {
        refuse("trace_window=marker: policy=trace-all has no single clock to position a "
               "schedule on; drop simpoints= or use policy=latch");
    }
    if (schedule) {
        need_key(window, "marker", "simpoints");
        if (key_count(window, "interval", 100000000) == 0) {
            refuse("trace_window=marker: interval must be positive");
        }
        key_count(window, "warmup", 0);
    }
}

// trace_window=MODE:KEY=VALUE+KEY=VALUE..., with `;` taken for `+`.
// PLAN 03 §T7: "Window { mode ∈ {ICOUNT, SYMBOL, SIMPOINT, MARKER}, start, stop (budget end),
// keys }"
Window window_of(const std::string &value)
{
    size_t colon = value.find(':');
    std::string name = value.substr(0, colon);
    std::string list = colon == std::string::npos ? "" : value.substr(colon + 1);
    const ModeKeys &mode = mode_of(name);
    Window window;

    window.mode = mode.mode;
    for (size_t at = 0; at < list.size();) {
        size_t end = std::min(list.find_first_of("+;", at), list.size());
        Arg key = split(list.substr(at, end - at), "window key");

        if (std::find(mode.keys.begin(), mode.keys.end(), key.key) == mode.keys.end()) {
            refuse("window key `%s` does not belong to window mode `%s`", key.key.c_str(),
                   mode.name);
        }
        if (!window.keys.emplace(key.key, key.value).second) {
            refuse("window key `%s` is given twice", key.key.c_str());
        }
        at = end + 1;
    }
    switch (mode.mode) {
    case WindowMode::ICOUNT:
        finish_icount(window);
        break;
    case WindowMode::SIMPOINT:
        finish_simpoint(window);
        break;
    case WindowMode::SYMBOL:
        finish_symbol(window);
        break;
    case WindowMode::MARKER:
        finish_marker(window);
        break;
    }
    return window;
}

// ---- the plugin's arguments ----
// PLAN 02 §8.6: "capture (`memdata`, `regdata`, `faults`, `interrupts`, `devio`, `physaddr`),
// wrong path (`wp`, `wpdepth`, `wp_memdata`, `wp_regdata`, `wpprune`)"

// The arguments that are one flag, one count or one string, by name (reference.rst "Plugin
// arguments").
struct FlagField {
    const char *key;
    bool Options::*member;
};

struct CountField {
    const char *key;
    uint64_t Options::*member;
};

struct TextField {
    const char *key;
    std::string Options::*member;
};

const FlagField FLAG_FIELDS[] = {
    { "wp", &Options::wp },
    { "memdata", &Options::memdata },
    { "regdata", &Options::regdata },
    { "faults", &Options::faults },
    { "interrupts", &Options::interrupts },
    { "devio", &Options::devio },
    { "physaddr", &Options::physaddr },
    { "static_templates", &Options::static_templates },
};

const CountField COUNT_FIELDS[] = {
    { "wpdepth", &Options::wpdepth },
    { "histogram", &Options::histogram },
    { "wp_template_limit", &Options::wp_template_limit },
    { "iframe_rate", &Options::iframe_rate },
    { "latch_timeout", &Options::latch_timeout },
    { "latch_idle_insns", &Options::latch_idle_insns },
    { "stall_ceiling_any", &Options::stall_ceiling_any },
};

const TextField TEXT_FIELDS[] = {
    { "outfile", &Options::outfile },
    { "compress", &Options::compress },
    { "program", &Options::program },
    { "comment", &Options::comment },
};

// Which of the arguments whose default is another argument's value were given.
struct Given {
    bool wp_memdata = false;
    bool wp_regdata = false;
};

// One plain argument, stored through its table row.  False when no table names the key.
// PLAN 02 §8.6: "windows and ending, `static_templates`/`static_depth`, outputs (`outfile`,
// `compress`, the stats log, `histogram`)"
bool set_field(Options &options, const Arg &arg)
{
    for (const FlagField &field : FLAG_FIELDS) {
        if (arg.key == field.key) {
            options.*field.member = flag_of(arg);
            return true;
        }
    }
    for (const CountField &field : COUNT_FIELDS) {
        if (arg.key == field.key) {
            options.*field.member = count_of(arg);
            return true;
        }
    }
    for (const TextField &field : TEXT_FIELDS) {
        if (arg.key == field.key) {
            options.*field.member = arg.value;
            return true;
        }
    }
    return false;
}

bool set_special(Options &options, Given &given, const Arg &arg)
{
    if (arg.key == "wp_memdata") {
        options.wp_memdata = flag_of(arg);
        given.wp_memdata = true;
    } else if (arg.key == "wp_regdata") {
        options.wp_regdata = flag_of(arg);
        given.wp_regdata = true;
    } else if (arg.key == "wpprune") {
        options.wpprune = small_of(arg, 2);
    } else if (arg.key == "static_depth") {
        options.static_depth = small_of(arg, std::numeric_limits<unsigned int>::max());
    } else if (arg.key == "trace_window") {
        options.window = window_of(arg.value);
    } else {
        return false;
    }
    return true;
}

// PLAN 04 §3.1: "Parse options into `Options` (the golden's surface, 02 §8.6"
// PLAN 04 §0.4: "No environment variable changes behaviour (02 §8.6, 02a §10)."
Options parse_options(int argc, char **argv)
{
    Options options;
    Given given;

    for (int i = 0; i < argc; i++) {
        Arg arg = split(argv[i], "plugin argument");

        if (!set_field(options, arg) && !set_special(options, given, arg)) {
            refuse("unknown plugin argument `%s`", arg.key.c_str());
        }
    }
    if (!given.wp_memdata) {
        options.wp_memdata = options.memdata;
    }
    if (!given.wp_regdata) {
        options.wp_regdata = options.regdata;
    }
    // A trace is named by its basename, and `.cst` behind the user's is the extension already.
    // PLAN 02 §8.6: "The user-facing surface is the golden's, as `quickstart` and `reference`
    // document it, options and defaults alike"
    const size_t base = options.outfile.size() - std::min<size_t>(options.outfile.size(), 4);

    if (options.outfile.compare(base, std::string::npos, ".cst") == 0) {
        options.outfile.erase(base);
    }
    if (options.outfile.empty()) {
        refuse("malformed value: outfile= names no file");
    }
    return options;
}

// ---- install ----

// The refusals that need the whole configuration.  Each names what the user must change.
// PLAN 04 §0.4: "Every refusal (install, START) goes through one function that prints the cause
// and exits non-zero."
// PLAN 02 §8.1: "a bare clock window is refused at install"
// PLAN 04 §3.1: "a system capture with `stall_ceiling_any=0` and neither dead latch"
// PLAN 04 §3.1: "root register (MIPS without a walker); `wpdepth <= 0` with `wp=1`"
//
// One install refusal asks a vCPU, and is made as the first one is: `check_root`.
// PLAN 04 §3.11: "`outfile` must therefore be a seekable file; a pipe is refused at install."
void check_install(const Tracer &state)
{
    const Options &options = state.options;
    bool marker = options.window && options.window->mode == WindowMode::MARKER;
    bool composed = marker && options.window->keys.count("simpoints") != 0;
    bool endless = options.stall_ceiling_any == 0 && options.latch_idle_insns == 0 &&
                   options.latch_timeout == 0;

    // PLAN 04 §3.1: "Build `Vocab` and `RegMap` for `info->target_name` (T1); refuse an unknown
    // target."
    // `Vocab` is one static table with nothing to build; the target's `RegMap` refuses a target
    // it has no rows for.
    static_cast<void>(RegMap(state.target_name.c_str()));
    if (state.system && !marker) {
        refuse("a system-mode capture needs a marker window: a clock cannot say whose "
               "instructions it counts.  Use trace_window=marker:simulation=<insns>, and "
               "compose a SimPoint schedule onto it with +simpoints=<path>");
    }
    if (!state.system && composed) {
        refuse("a schedule composed onto a marker is a system-mode window; under qemu-user "
               "use trace_window=simpoint:file=<path>");
    }
    if (state.system && endless) {
        refuse("this capture cannot end: stall_ceiling_any=0 with neither latch_idle_insns "
               "nor latch_timeout");
    }
    if (options.wp && options.wpdepth == 0) {
        refuse("wpdepth must be positive when wp=1");
    }
    // PLAN 02 §8.6: "outputs (`outfile`, `compress`, the stats log, `histogram`)"
    if (options.histogram > HISTOGRAM_MOST) {
        refuse("histogram=%llu is past %u slices",
               static_cast<unsigned long long>(options.histogram), HISTOGRAM_MOST);
    }
    if (!outfile_seekable(options.outfile + ".cst")) {
        refuse("outfile=%s: %s.cst is not a regular file; the container's member headers are "
               "patched in place at its close, so it cannot be a pipe or a device",
               options.outfile.c_str(), options.outfile.c_str());
    }
}

// The QEMU command line, for the header's provenance.
// PLAN 02 §8.6: "provenance in every header (`program`, `comment`, the QEMU command line, the
// ISA)"
std::string command_line()
{
    std::ifstream file("/proc/self/cmdline", std::ios::binary);
    std::string line((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());

    std::replace(line.begin(), line.end(), '\0', ' ');
    while (!line.empty() && line.back() == ' ') {
        line.pop_back();
    }
    return line;
}

// A record's address space is its page-table root, and a core with no root register has
// none to carry.  A vCPU is made before any runs, so this is still an install refusal.
// PLAN 04 §3.1: "`qemu_plugin_addr_space_root` reporting no"
// PLAN 02a §8: "the plugin's refusals happen before the first vCPU runs"
void check_root(unsigned int vcpu)
{
    const char *reason = nullptr;
    uint64_t root = 0;

    if (tracer().system && !qemu_plugin_addr_space_root(vcpu, &root, &reason) &&
        reason != nullptr) {
        refuse("this core has no address-space root register (%s), and a record's address "
               "space is its page-table root: choose a core that has one", reason);
    }
}

// PLAN 04 §3.1: "allocate the per-vCPU record: `VcpuDecode`, `VcpuBuild`, `Context`,
// `Exclusion`, the access buffer"
void vcpu_init(qemu_plugin_id_t, unsigned int vcpu)
{
    VcpuSlot &slot = vcpu_slot(vcpu);

    check_root(vcpu);
    if (slot.load() == nullptr) {
        slot.store(new Vcpu());
    } else {
        // qemu-user gives a new thread the index of a vCPU that has ended: the entry the
        // ended thread left open is sealed before the record serves the new one.
        // PLAN 02 §0: "Whatever takes execution away mid-block (a fault, an interrupt, an
        // address-space change, a close with no boundary coming, a wrong-path fetch fault) ends
        // the entry there."
        std::lock_guard<std::mutex> hold(tracer().lock);

        // The emulator delivers every instruction of the new thread until it is told less, and
        // its position is between blocks.
        // PLAN 02 §5.3: "In user mode each `clone` is its own thread and its exit is recorded"
        Vcpu &self = *slot.load();

        seal(vcpu, SealHow::CUT);
        self.build.thread_ends = false;
        self.build.index = 0;
        self.level = QEMU_PLUGIN_AFTER_ALL;
    }
    // A segment opened before any vCPU started, the whole run's among them, has its page
    // mappings from the first that does: the program is loaded by then, and none of it has
    // run.
    // PLAN 02 §9.6: "The page mappings in force when the segment opens are recorded as a
    // separate member of the trace container"
    record_mappings(vcpu);
    // A user-mode vCPU is one guest thread for as long as it runs, in the process's one
    // address space; a system-mode vCPU starts in a thread of the kernel's own, which its work
    // is until the kernel is seen to switch.  Its gate is read as it starts.
    // PLAN 02 §5.3: "In user mode each `clone` is its own thread and its exit is recorded"
    // PLAN 03 §T4: "It is called at every `AS_CHANGE`, at vCPU start, and at the vCPU's next tick
    // after a latch change"
    start_context(vcpu);
    // PLAN 02 §8.2: "In user mode the count is kept per thread, as the BBV plugin keeps it"
    count_starts(vcpu);
    // PLAN 04 §3.1: "system mode or `marker` window), `cpu_events_set(on)` per vCPU at init"
    qemu_plugin_cpu_events_set(vcpu, true);
}

// The program's exit closes every segment still open.
// PLAN 02 §8.5: "A segment closes by exactly one of: its budget; END; program exit (user
// mode);"
void at_exit(qemu_plugin_id_t, void *)
{
    Tracer &state = tracer();
    std::lock_guard<std::mutex> hold(state.lock);

    // With no segment open nothing is to be closed: a refusal exits here with its vCPUs still
    // running.
    // PLAN 02 §8.3: "If the run ends before the last scheduled region is traced, the tracer
    // alarms loudly, naming the regions not traced"
    if (state.segments.empty()) {
        alarm_unopened();
        return;
    }
    // The emulator has stopped every vCPU ahead of this call, and none runs the tracer again.
    // The thread that made the exit call was delivered it, and has nothing open.  An exit that
    // comes while the emulator is being asked to stop for a window's close is that close's.
    end_run(state.closing ? state.reason : Close::EXIT);
}

// The machine's shutdown and its reset, as the emulator tells them: on a vCPU, before it takes
// the machine down, with every other vCPU outside the code it executes.  An instruction in
// flight on the vCPU told has had no `after`, so no entry's range holds it.
// PLAN 04 §2.7: "`qemu_plugin_register_vm_shutdown_cb`/`vm_reset_cb` dispatched on a vCPU thread
// before teardown"
void vm_shutdown(unsigned int, bool)
{
    machine_ends(Close::SHUTDOWN);
}

void vm_reset(unsigned int, bool)
{
    machine_ends(Close::RESET);
}

// The device hook's three events: a request's start and its completion, on whichever thread of
// the emulator's the device runs, and a doorbell, on the vCPU whose store rang it.
// PLAN 04 §2.7: "`qemu_plugin_register_devio_cb` from the block backend with the per-vCPU
// doorbell FIFO matched by device token"
void devio_issue(const DevioRequest *req)
{
    request_starts(*req);
}

void devio_complete(uint64_t id)
{
    request_completes(id);
}

void devio_doorbell(unsigned int vcpu, uint64_t doorbell)
{
    doorbell_rung(vcpu, doorbell);
}

} // namespace

// The run's state is made at first use and never destroyed, and neither is a vCPU's record:
// the process can exit while other vCPU threads are still inside the plugin, and they must
// find both whole.
Tracer &tracer()
{
    static Tracer *const state = new Tracer();

    return *state;
}

Vcpu &vcpu_of(unsigned int vcpu)
{
    return *vcpu_chunks[vcpu >> VCPU_CHUNK_BITS].load(std::memory_order_relaxed)
                [vcpu & ((1u << VCPU_CHUNK_BITS) - 1)].load(std::memory_order_relaxed);
}

// PLAN 04 §3.5: "T7 sets the flag on every vCPU at each latch change"
Vcpu *vcpu_record(unsigned int vcpu)
{
    const VcpuSlot *slots = vcpu_chunks[vcpu >> VCPU_CHUNK_BITS].load(std::memory_order_acquire);

    return slots != nullptr ? slots[vcpu & ((1u << VCPU_CHUNK_BITS) - 1)].load() : nullptr;
}

} // namespace champsim_tracer

// PLAN 02a §8: "the plugin's refusals happen before the first vCPU runs"
QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info,
                                           int argc, char **argv)
{
    using namespace champsim_tracer;
    Tracer &state = tracer();

    state.id = id;
    state.system = info->system_emulation;
    state.target_name = info->target_name;
    state.command = command_line();
    state.options = parse_options(argc, argv);
    check_install(state);
    // A user-mode run has no physical page to record: the option carries nothing there, and
    // the header does not say it does.
    // PLAN 02 §1: "in system mode with `physaddr=1` the physical page it touched"
    state.options.physaddr = state.options.physaddr && state.system;
    if (state.options.window) {
        auto policy = state.options.window->keys.find("policy");

        if (policy != state.options.window->keys.end() && policy->second == "trace-all") {
            state.latches.policy = Policy::TRACE_ALL;
        }
    }

    // PLAN 04 §3.1: "`vcpu_tb_trans` (T2.translate + T7.tick registration)"
    // Every other part's registration is added by the part's own commit.
    qemu_plugin_register_vcpu_init_cb(id, vcpu_init);
    qemu_plugin_register_vcpu_tb_trans_cb(id, translate);
    // PLAN 03 §6: "the memory limit drops written WP template content; no TB flush"
    qemu_plugin_register_flush_cb(id, reclaim);
    // PLAN 03 §P3: "The queue never drops. The plugin drains at the start of every `after`"
    qemu_plugin_register_vcpu_events_waiting_cb(id, waiting);
    // PLAN 04 §3.1: "`atexit`/`vm_shutdown`/`vm_reset` (T7 closes)"
    qemu_plugin_register_atexit_cb(id, at_exit, nullptr);
    qemu_plugin_register_vm_shutdown_cb(id, vm_shutdown);
    qemu_plugin_register_vm_reset_cb(id, vm_reset);
    // PLAN 04 §3.1: "`atexit`/`vm_shutdown`/`vm_reset` (T7 closes), devio (T9)"
    if (state.system && state.options.devio) {
        qemu_plugin_register_devio_cb(id, devio_issue, devio_complete, devio_doorbell);
    }
    // A system-mode capture has a marker window, or was refused above.
    // PLAN 04 §3.1: "nosplit sequences (T7 markers, system mode or `marker` window)"
    if (marker_window(state.options)) {
        register_markers();
    }
    // PLAN 04 §3.5: "T7 sets the flag on every vCPU at each latch change"
    state.counting = qemu_plugin_scoreboard_u64(qemu_plugin_scoreboard_new(sizeof(uint64_t)));
    // PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
    // next boundary"
    state.ahead = qemu_plugin_scoreboard_u64(qemu_plugin_scoreboard_new(sizeof(uint64_t)));
    // PLAN 04 §3.1: "Open the first `Segment` when the window is "whole run" (no
    // `trace_window`); otherwise the window opens by T7."
    arm_window();
    return 0;
}
