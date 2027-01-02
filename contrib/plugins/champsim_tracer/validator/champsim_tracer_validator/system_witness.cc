/*
 * ChampSim Tracer validator: a witness of what a marked program ran
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * A second plugin, loaded beside the tracer in one run, or alone.  It has no block, no entry, no
 * thread and no gate: it counts, by address, the instructions begun in the address space START
 * ran in, on every processor, from the first after the function that holds START to the last of
 * the END sequence, and those of them that raised.  An instruction that raised and ran again is
 * begun twice, and one that decodes to nothing, which can only raise, is not counted.  One that
 * repeats in itself is begun once an iteration.
 * PLAN 04 §7: "system cells: marked process traced whole"
 *
 * That an instruction raised is read off what runs next and off the architecture's own record of
 * where the exception was taken: the next instruction is not the one after it, and the exception
 * PC names it.  An exception the instruction is made for (a call, a trap) names it too on some
 * targets, and it retires.  The pair of addresses is written; whether the second is a vector is
 * the reader's to judge, which knows the kernel.
 * PLAN 02 §3.1: "it retired whole or it raised, and the faulting attempt is never a partial
 * execution `[note 2026-11-05]`."
 *
 *   system_witness.so,start=<hex>,end=<hex>,marker=<lo>:<hi>,epc=<which>,out=<path>
 *                    [,text=<lo>:<hi>][,tag=<hex>][,access=<1|0>:<hex>[:<number>:<mask>]]
 *                    [,events=1,taken=<hex>[:<hex>...]]
 *
 * start, end   the bytes of the two sequences
 * marker       the addresses of the function that holds START
 * epc          where the processor's record of where an exception was taken is read:
 *              regs:<number>[@<privilege>[@<vector>]][:...]  the system registers of these
 *              numbers, each the record of the exceptions taken to that privilege where one is
 *              given, and those exceptions' handler beginning at that address;
 *              stack                        the processor pushes it;
 *              insn:<value>:<mask>:<shift>  the general register the kernel's own instruction puts
 *              it in, by the instruction's bits and the place of the register's number in them;
 *              a handler that never reads it is left by a return, to that very place
 * text         the addresses of the kernel's code, its vectors aside where they are apart
 * tag          the bits of a root that name no other table of the program's (0xfff unless given)
 * access       an instruction's bytes by which the kernel permits itself a program's pages (1) or
 *              refuses them (0); it does so where the general register of the number, if one is
 *              given, holds the mask's bits.  Given as often as there are such instructions
 * events       read the instrument's event queue instead, which has one reader: the plugin is
 *              then loaded without the tracer
 * taken        the addresses one of which the kernel runs, once, for each interrupt taken
 *
 * `out` is written where END's last instruction begins, a fact a line:
 *   root r            the page-table root START ran under, whole
 *   first pc          the first instruction counted
 *   own pc            the first counted that began at a program's privilege in START's space
 *   last pc           END's last
 *   ran pc n          n instructions begun at pc
 *   raised pc to n    n times the exception PC named pc where the instruction at `to` began next
 *   away pc n         n times the root changed to another after the instruction at pc
 *   refused n of m    of m returns to START's root, n found the kernel's access refused
 *   interrupts n returned m wrong k open j taken t      (events=1)
 */
#include <algorithm>
#include <array>
#include <atomic>
#include <cinttypes>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <glib.h>

G_BEGIN_DECLS
#include "qemu-plugin.h"
G_END_DECLS

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;

namespace {

enum class What : uint8_t { ORDINARY, OPENS, CLOSES };
enum class State : uint8_t { BEFORE, OPENED, COUNTING, DONE };

// An instruction that permits or refuses the kernel's own access to a program's pages.
struct Guard {
    std::string bytes;
    bool permits = false;
    unsigned number = 0;
    uint64_t mask = 0;                      // 0: whatever the registers hold
};

// An address instructions run at.  It is one for the run, however often it is translated.
struct Site {
    uint64_t pc = 0;
    uint64_t size = 0;
    std::atomic<uint64_t> begun{0};
    std::atomic<uint64_t> away{0};
    What what = What::ORDINARY;
    bool decodes = true;
    bool traps = false;                     // the exception it takes is what it is for
    bool slot = false;                      // the delay slot of the branch before it
    bool branches = false;                  // it ends a block
    bool returns = false;                   // it returns from an exception
    int reads = -1;                         // the general register it puts the exception PC in
    bool taken = false;
    const Guard *guard = nullptr;
};

struct Departure {
    uint64_t pc = 0, root = 0;
};

// A register that holds where an exception was taken: the privilege it is the record of, or -1
// where the processor has one record, and where a handler at that privilege begins, or 0.
struct Record {
    qemu_plugin_register *reg = nullptr;
    int level = -1;
    uint64_t vector = 0;
};

// What is a processor's own; its thread alone touches it.
struct Cpu {
    std::map<unsigned, qemu_plugin_register *> general;     // the general registers by number
    std::vector<Record> epc;                // the exception PC's registers
    qemu_plugin_register *sp = nullptr;
    uint64_t governs = 0;                   // the root in force
    bool is_home = false;
    bool refuses = false;                   // what the last of `guards` to run did
    Site *previous = nullptr;               // the instruction begun last, in START's space
    const Site *last = nullptr;             // and in any; and whether it was counted
    bool last_counted = false;
    bool last_user = false;                 // whether it began at the program's privilege
    uint64_t branch = 0;                   // the instruction before `last`
    // What may have raised, until the kernel reads where the exception was taken: the
    // instruction, the branch it is the slot of or 0, and what began next.
    const Site *suspect = nullptr;
    uint64_t suspect_branch = 0, suspect_to = 0;
    std::vector<Departure> departures;
};

// How the exception PC is read: see `epc` above.
struct Epc {
    enum class How : uint8_t { NONE, STACK, REGS, INSN } how = How::NONE;
    std::map<unsigned, Record> numbers;     // REGS: by a register's number, `reg` not yet known
    uint32_t value = 0, mask = 0;
    unsigned shift = 0;
};

constexpr size_t MOST_CPUS = 8;

std::string start_bytes, end_bytes, out_path;
Epc epc_is;
uint64_t marker_lo, marker_hi, text_lo, text_hi, tag = 0xfff;
bool events;
std::vector<Guard> guards;                  // filled at install, and then only read
std::set<uint64_t> taken_at;

std::mutex sites_lock;                      // translation adds sites; execution only counts
std::unordered_map<uint64_t, std::unique_ptr<Site>> sites;
std::map<std::pair<uint64_t, uint64_t>, uint64_t> raised;       // under sites_lock

std::atomic<State> state{State::BEFORE};
// PLAN 02 §8.5: "Before a window opens nothing is recorded, but the position and thread identity
// are kept exactly"
qemu_plugin_u64 watching;                   // a processor's: its instructions call the witness
unsigned int opener;                        // the processor START ran on
uint64_t home_root;                         // START's root, whole
uint64_t first_pc;
std::atomic<uint64_t> first_own{0};         // 0: none yet
std::atomic<uint64_t> refused{0}, homecomings{0};
uint64_t entered, returned, wrong, interrupts_taken;    // events: one processor
std::array<Cpu, MOST_CPUS> cpus;

[[noreturn]] void give_up(const std::string &why)
{
    std::fprintf(stderr, "system_witness: %s\n", why.c_str());
    std::exit(EXIT_FAILURE);
}

uint64_t value_of(qemu_plugin_register *handle, bool &known)
{
    g_autoptr(GByteArray) read = g_byte_array_new();
    uint64_t value = 0;

    known = handle != nullptr && qemu_plugin_read_register(handle, read) > 0;
    if (known) {
        std::memcpy(&value, read->data, std::min<size_t>(read->len, sizeof value));
    }
    return value;
}

// While a kernel has its page walker stopped, as MIPS's has about a change of the TLB, the root it
// had governs: `otherwise`.
// PLAN 04 §2.3: "MIPS `PWBase` write while the walker is on and `PWCtl.PWEn` rising"
uint64_t root_of(unsigned int vcpu, uint64_t otherwise)
{
    const char *reason = nullptr;
    uint64_t root = 0;

    return qemu_plugin_addr_space_root(vcpu, &root, &reason) ? root : otherwise;
}

// Whether the root is the program's: START's, but for the bits below a page's size, which are a
// tag's (x86 PCID) and which the kernel may give a program others of, and where the kernel keeps
// tables of its own for the program, the bit that tells the two apart.
// PLAN 02 §5.4: "The ASID tags its TLB entries and equals the page-table root in nearly every case;
// an OS may reassign it (rollover) or number it per CPU."
bool homely(uint64_t root)
{
    return ((root ^ home_root) & ~tag) == 0;
}

// The kernel's restriction is no register a plugin reads, so it is followed by the instructions
// that set it.  An exception that sets it by itself is not followed: that counts too few.
// PLAN 02 §5.1: "so the guest's access restrictions, PAN or SMAP, never apply to it"
void restricted(Cpu &cpu, const Guard &guard)
{
    uint64_t value = 0;

    if (guard.mask != 0) {
        const auto reg = cpu.general.find(guard.number);
        bool known = false;

        value = value_of(reg == cpu.general.end() ? nullptr : reg->second, known);
        if (!known) {
            return;
        }
    }
    if ((value & guard.mask) == guard.mask) {
        cpu.refuses = !guard.permits;
    }
}

void report(const Site &last)
{
    FILE *out = std::fopen(out_path.c_str(), "w");
    size_t open = 0;

    if (out == nullptr) {
        give_up(out_path + " cannot be written");
    }
    std::fprintf(out, "root %" PRIx64 "\nfirst %" PRIx64 "\nlast %" PRIx64 "\n", home_root,
                 first_pc, last.pc);
    std::fprintf(out, "own %" PRIx64 "\n", first_own.load());
    std::fprintf(out, "refused %" PRIu64 " of %" PRIu64 "\n", refused.load(), homecomings.load());
    for (const Cpu &cpu : cpus) {
        open += cpu.departures.size();
    }
    if (events) {
        std::fprintf(out, "interrupts %" PRIu64 " returned %" PRIu64 " wrong %" PRIu64
                     " open %zu taken %" PRIu64 "\n", entered, returned, wrong, open,
                     interrupts_taken);
    }
    std::lock_guard<std::mutex> hold(sites_lock);
    for (const auto &row : sites) {
        const Site &site = *row.second;
        if (site.begun != 0) {
            std::fprintf(out, "ran %" PRIx64 " %" PRIu64 "\n", site.pc, site.begun.load());
        }
        if (site.away != 0) {
            std::fprintf(out, "away %" PRIx64 " %" PRIu64 "\n", site.pc, site.away.load());
        }
    }
    for (const auto &row : raised) {
        std::fprintf(out, "raised %" PRIx64 " %" PRIx64 " %" PRIu64 "\n", row.first.first,
                     row.first.second, row.second);
    }
    std::fclose(out);
}

// Each interrupt the queue shows is kept with the place it departed from.  An exception return
// the queue shows that goes to such a place, in its address space, is the interrupt's, and the
// instruction that begins now is there; any other return is an exception's own.
// PLAN 02a §3: "**Asynchronous interrupt entry**, with the departure PC, and the return to that
// PC in the departed context (02 §4)."
void drain(unsigned int vcpu, uint64_t pc)
{
    std::vector<Departure> &departures = cpus[vcpu].departures;
    size_t n = 0;
    const Event *const queue = qemu_plugin_drain_cpu_events(vcpu, &n);

    for (size_t i = 0; i < n; i++) {
        const Event &e = queue[i];
        if (e.type == EVENT_INT_ENTER) {
            entered++;
            departures.push_back(Departure{ e.pc, e.stamp.root });
        } else if (e.type == EVENT_EXC_RETURN) {
            auto open = departures.end();

            while (open != departures.begin() &&
                   ((open - 1)->pc != e.pc || (open - 1)->root != e.stamp.root)) {
                --open;
            }
            if (open != departures.begin()) {
                returned++;
                wrong += i + 1 == n && pc != e.pc;
                departures.erase(open - 1);
            }
        }
    }
}

// Whether the processor's record of its last exception names `pc`.  A processor that pushes it
// does so with a word of cause above it or without.  One that keeps a record for each privilege
// an exception is taken to wrote that of the privilege the handler begins at, `level`.  The
// record of a lower privilege is this exception's too where the handler's own names the first
// instruction of that privilege's handler: the instruction raised to the lower privilege, and
// ahead of the first instruction there an interrupt was taken to this one.  Any other record
// still names where an older exception was taken (an interrupt taken to one privilege ahead of
// an instruction, and one taken to another behind it), and names nothing here.
// PLAN 02 §3.1: "The instruction does not retire. The handler runs on behalf of the faulting
// thread, one nesting level deeper."
bool named(const Cpu &cpu, uint64_t pc, int level)
{
    bool known = false;

    if (cpu.sp != nullptr) {
        g_autoptr(GByteArray) frame = g_byte_array_new();
        const uint64_t at = value_of(cpu.sp, known);
        uint64_t word[2] = {};

        if (!known || !qemu_plugin_read_memory_vaddr(at, frame, sizeof word)) {
            return false;
        }
        std::memcpy(word, frame->data, sizeof word);
        return word[0] == pc || word[1] == pc;
    }
    uint64_t own = 0;
    bool own_known = false;

    for (const Record &record : cpu.epc) {
        if (record.level == level) {
            own = value_of(record.reg, own_known);
        }
    }
    for (const Record &record : cpu.epc) {
        if (value_of(record.reg, known) != pc || !known) {
            continue;
        }
        if (record.level < 0 || record.level == level ||
            (record.level < level && own_known && record.vector != 0 && own == record.vector)) {
            return true;
        }
    }
    return false;
}

// `last` raised, and `to` began next; with it the branch it is the delay slot of, if that is what
// the exception PC named: a slot's exception names its branch, and neither has retired.
// PLAN 02 §2: "A fault in a slot re-executes the branch: neither retires, and the entry's range
// ends before the branch."
void raise(uint64_t last, uint64_t branch, uint64_t to)
{
    std::lock_guard<std::mutex> hold(sites_lock);

    raised[{ last, to }]++;
    if (branch != 0) {
        raised[{ branch, to }]++;
    }
}

// Where the exception PC is known only once the kernel reads it: the instruction that began last
// has read it, or has returned to it, so what was suspected did raise or did not.
void read_late(Cpu &cpu, const Site &site)
{
    const Site &last = *cpu.last;
    uint64_t epc = site.pc;

    if (cpu.suspect == nullptr || (last.reads < 0 && !last.returns)) {
        return;
    }
    if (last.reads >= 0) {
        const auto reg = cpu.general.find(static_cast<unsigned>(last.reads));
        bool known = false;

        epc = value_of(reg == cpu.general.end() ? nullptr : reg->second, known);
        if (!known) {
            give_up("the register the exception PC is read into is none of the processor's");
        }
    }
    if (epc == cpu.suspect->pc) {
        raise(epc, 0, cpu.suspect_to);
    } else if (cpu.suspect->slot && epc == cpu.suspect_branch) {
        raise(cpu.suspect->pc, epc, cpu.suspect_to);
    } else if (last.reads < 0) {
        // It went elsewhere: an interrupt was taken where it returned to, before an instruction
        // began there, and that one's exception PC is the place still.
        return;
    }
    cpu.suspect = nullptr;
}

// The instruction at `site` begins on the processor, at the privilege `level`: did the one before
// it there raise?
void followed(Cpu &cpu, const Site &site, int level)
{
    const Site *const last = cpu.last;

    if (last == nullptr) {
        return;
    }
    if (epc_is.how == Epc::How::INSN) {
        read_late(cpu, site);
    }
    if (!cpu.last_counted || last->traps || !last->decodes || site.pc == last->pc + last->size) {
        return;
    }
    if (epc_is.how == Epc::How::INSN) {
        // A branch of the kernel's goes elsewhere as a matter of course, and so does its delay
        // slot, to code of the kernel's.  What is suspected is any instruction of the program's,
        // whose exception is the way into the kernel; and of the kernel's one that is no branch,
        // or a slot with no such code after it.
        const bool went = last->slot && site.pc >= text_lo && site.pc < text_hi;
        if (cpu.last_user || (!last->branches && !went)) {
            cpu.suspect = last;
            cpu.suspect_branch = cpu.branch;
            cpu.suspect_to = site.pc;
        }
    } else if (named(cpu, last->pc, level)) {
        raise(last->pc, 0, site.pc);
    } else if (last->slot && named(cpu, cpu.branch, level)) {
        raise(last->pc, cpu.branch, site.pc);
    }
}

void counted(unsigned int vcpu, Cpu &cpu, Site &site)
{
    cpu.governs = root_of(vcpu, cpu.governs);
    const bool now = homely(cpu.governs);
    const int level = static_cast<int>(qemu_plugin_priv_level(vcpu));

    if (events) {
        drain(vcpu, site.pc);
        interrupts_taken += site.taken;
    }
    if (now && !cpu.is_home) {
        homecomings++;
        refused += cpu.refuses;
    } else if (!now && cpu.is_home && cpu.previous != nullptr) {
        cpu.previous->away++;
    }
    cpu.is_home = now;
    followed(cpu, site, level);
    cpu.branch = cpu.last != nullptr ? cpu.last->pc : 0;
    cpu.last = &site;
    cpu.last_counted = now;
    cpu.last_user = level == PRIV_USER;
    if (now && cpu.last_user && first_own.load() == 0) {
        // An interrupt taken as the marker's function is left makes the first instruction
        // counted the kernel's, which a trace without its handlers does not begin at.
        // PLAN 02 §4: "The handler and everything it runs are excluded, from"
        uint64_t none = 0;

        first_own.compare_exchange_strong(none, site.pc);
    }
    if (now) {
        // PLAN 02 §1.6: "It does not retire; the exception follows (§3.1)."
        site.begun += site.decodes;
        cpu.previous = &site;
    }
}

// Every processor's instructions call the witness from START to END, and none but START and the
// guards does ahead of it or behind: a guest boots under the witness as it boots with none.
// The processors are told before the window is said to be open, so one that finds it open
// has been told.
// PLAN 02 §7.2: "shifts guest-visible time as little as possible, and the remaining shift is
// measured and reported"
void watch(bool on)
{
    for (int vcpu = 0; vcpu < qemu_plugin_num_vcpus(); vcpu++) {
        qemu_plugin_u64_set(watching, vcpu, on);
    }
}

// Whether the window is open for the instruction that begins; it opens on the processor START
// runs on once the function that holds it is left, and on the others with it.
bool counting(unsigned int vcpu, Cpu &cpu, const Site &site)
{
    switch (state.load()) {
    case State::BEFORE:
        if (site.what == What::OPENS) {
            opener = vcpu;
            home_root = cpu.governs = root_of(vcpu, 0);
            cpu.is_home = true;
            if (events) {
                qemu_plugin_cpu_events_set(vcpu, true);
            }
            watch(true);
            state = State::OPENED;
        }
        return false;
    case State::OPENED:
        if (vcpu != opener || (site.pc >= marker_lo && site.pc < marker_hi)) {
            if (events) {
                drain(vcpu, site.pc);
                interrupts_taken += site.taken;
            }
            return false;
        }
        first_pc = site.pc;
        state = State::COUNTING;
        return true;
    case State::COUNTING:
        return true;
    case State::DONE:
        break;
    }
    return false;
}

// PLAN 02a §2: "**Retirement:** whether the instruction retired or raised."
void begins(unsigned int vcpu, void *udata)
{
    Site &site = *static_cast<Site *>(udata);
    Cpu &cpu = cpus[vcpu];

    if (site.guard != nullptr) {
        restricted(cpu, *site.guard);
    }
    if (!counting(vcpu, cpu, site)) {
        return;
    }
    counted(vcpu, cpu, site);
    if (site.what == What::CLOSES && cpu.is_home) {
        state = State::DONE;
        watch(false);
        report(site);
    }
}

// Whether `sequence` ends the first `end` bytes of a translation block's.
bool ends(const std::string &bytes, size_t end, const std::string &sequence)
{
    return end >= sequence.size() &&
           bytes.compare(end - sequence.size(), sequence.size(), sequence) == 0;
}

// What of an address the bytes there say.
void describe(Site &site, const InsnFacts &facts, const std::string &bytes, size_t at)
{
    if (ends(bytes, bytes.size(), start_bytes)) {
        site.what = What::OPENS;
    } else if (ends(bytes, bytes.size(), end_bytes)) {
        site.what = What::CLOSES;
    }
    site.size = bytes.size() - at;
    site.decodes = std::strcmp(facts.word, QEMU_PLUGIN_WORD_UNDEFINED) != 0;
    site.traps = facts.kind == KIND_SYSCALL;
    site.slot = facts.delay_slot;
    site.branches = facts.kind != KIND_NONE;
    site.returns = facts.kind == KIND_ERET;
    site.reads = -1;
    if (epc_is.how == Epc::How::INSN && site.size == sizeof(uint32_t)) {
        uint32_t word = 0;

        std::memcpy(&word, &bytes[at], sizeof word);
        if ((word & epc_is.mask) == epc_is.value) {
            site.reads = static_cast<int>(word >> epc_is.shift & 31);
        }
    }
    site.taken = taken_at.count(site.pc) != 0;
    site.guard = nullptr;
    for (const Guard &guard : guards) {
        if (bytes.compare(at, site.size, guard.bytes) == 0) {
            site.guard = &guard;
        }
    }
}

// PLAN 02a §7: "The translator never ends a translation block inside a registered byte sequence,
// so the plugin sees a marker whole at translation"
void translated(qemu_plugin_id_t, struct qemu_plugin_tb *tb)
{
    const size_t n = qemu_plugin_tb_n_insns(tb);
    std::string bytes;

    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        const size_t size = qemu_plugin_insn_size(insn), at = bytes.size();
        const uint64_t pc = qemu_plugin_insn_vaddr(insn);

        bytes.resize(at + size);
        qemu_plugin_insn_data(insn, &bytes[at], size);

        std::lock_guard<std::mutex> hold(sites_lock);
        std::unique_ptr<Site> &site = sites[pc];
        if (!site) {
            site = std::make_unique<Site>();
            site->pc = pc;
        }
        describe(*site, *qemu_plugin_insn_facts(insn), bytes, at);
        // PLAN 02 §7.2: "shifts guest-visible time as little as possible, and the remaining
        // shift is measured and reported"
        if (site->guard != nullptr || site->what == What::OPENS) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, begins, QEMU_PLUGIN_CB_R_REGS,
                                                   site.get());
        } else {
            qemu_plugin_register_vcpu_insn_exec_cond_cb(insn, begins, QEMU_PLUGIN_CB_R_REGS,
                                                        QEMU_PLUGIN_COND_NE, watching, 0,
                                                        site.get());
        }
    }
}

// PLAN 04 §2.4: "in this build they enumerate and read the declared regfile"
void started(qemu_plugin_id_t, unsigned int vcpu)
{
    g_autoptr(GArray) registers = qemu_plugin_get_registers();

    if (vcpu >= MOST_CPUS) {
        give_up("more processors than it has places for");
    }
    Cpu &cpu = cpus[vcpu];
    for (guint i = 0; i < registers->len; i++) {
        const auto &reg = g_array_index(registers, qemu_plugin_reg_descriptor, i);
        if (reg.role == REG_ROLE_GPR) {
            cpu.general[reg.arch_id] = reg.handle;
            if (epc_is.how == Epc::How::STACK && reg.arch_id == 4) {        // RSP
                cpu.sp = reg.handle;
            }
        } else if (reg.role == REG_ROLE_SYS && epc_is.numbers.count(reg.arch_id) != 0) {
            cpu.epc.push_back(epc_is.numbers.at(reg.arch_id));
            cpu.epc.back().reg = reg.handle;
        }
    }
    if ((epc_is.how == Epc::How::STACK && cpu.sp == nullptr) ||
        cpu.epc.size() != epc_is.numbers.size()) {
        give_up("the exception PC is no register of the processor's");
    }
}

std::string unhex(const std::string &text)
{
    std::string out;

    for (size_t i = 0; i + 1 < text.size(); i += 2) {
        out.push_back(static_cast<char>(std::stoul(text.substr(i, 2), nullptr, 16)));
    }
    return out;
}

// The parts of `text` between colons.
std::vector<std::string> parts(const std::string &text)
{
    std::vector<std::string> out(1);

    for (char c : text) {
        if (c == ':') {
            out.emplace_back();
        } else {
            out.back().push_back(c);
        }
    }
    return out;
}

bool take_epc(const std::vector<std::string> &part)
{
    if (part[0] == "stack") {
        epc_is.how = Epc::How::STACK;
    } else if (part[0] == "regs" && part.size() > 1) {
        epc_is.how = Epc::How::REGS;
        for (size_t i = 1; i < part.size(); i++) {
            const size_t at = part[i].find('@'), then = part[i].find('@', at + 1);
            Record &record = epc_is.numbers[std::stoul(part[i])];

            if (at != std::string::npos) {
                record.level = std::stoi(part[i].substr(at + 1));
            }
            if (at != std::string::npos && then != std::string::npos) {
                record.vector = std::stoull(part[i].substr(then + 1), nullptr, 16);
            }
        }
    } else if (part[0] == "insn" && part.size() == 4) {
        epc_is.how = Epc::How::INSN;
        epc_is.value = std::stoul(part[1], nullptr, 16);
        epc_is.mask = std::stoul(part[2], nullptr, 16);
        epc_is.shift = std::stoul(part[3]);
    }
    return epc_is.how != Epc::How::NONE;
}

bool take(const std::string &name, const std::string &value)
{
    const std::vector<std::string> part = parts(value);

    if (name == "start") {
        start_bytes = unhex(value);
    } else if (name == "end") {
        end_bytes = unhex(value);
    } else if (name == "marker" && part.size() == 2) {
        marker_lo = std::stoull(part[0], nullptr, 16);
        marker_hi = std::stoull(part[1], nullptr, 16);
    } else if (name == "text" && part.size() == 2) {
        text_lo = std::stoull(part[0], nullptr, 16);
        text_hi = std::stoull(part[1], nullptr, 16);
    } else if (name == "epc") {
        return take_epc(part);
    } else if (name == "tag") {
        tag = std::stoull(value, nullptr, 16);
    } else if (name == "taken") {
        for (const std::string &at : part) {
            taken_at.insert(std::stoull(at, nullptr, 16));
        }
    } else if (name == "access" && (part.size() == 2 || part.size() == 4)) {
        guards.push_back(Guard{ unhex(part[1]), part[0] == "1" });
        if (part.size() == 4) {
            guards.back().number = std::stoul(part[2]);
            guards.back().mask = std::stoull(part[3], nullptr, 16);
        }
    } else if (name == "out") {
        out_path = value;
    } else if (name == "events") {
        events = value == "1";
    } else {
        return false;
    }
    return true;
}

} // namespace

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *, int argc,
                                           char **argv)
{
    for (int i = 0; i < argc; i++) {
        const std::string arg = argv[i];
        const size_t at = arg.find('=');

        if (at == std::string::npos || !take(arg.substr(0, at), arg.substr(at + 1))) {
            std::fprintf(stderr, "system_witness: %s is no option\n", argv[i]);
            return -1;
        }
    }
    if (start_bytes.empty() || end_bytes.empty() || out_path.empty() ||
        epc_is.how == Epc::How::NONE || marker_lo >= marker_hi || events == taken_at.empty()) {
        std::fprintf(stderr, "system_witness: start, end, marker, epc and out are needed, and "
                     "events with taken\n");
        return -1;
    }
    // PLAN 02 §8.5: "Before a window opens nothing is recorded, but the position and thread
    // identity are kept exactly"
    watching = qemu_plugin_scoreboard_u64(qemu_plugin_scoreboard_new(sizeof(uint64_t)));
    qemu_plugin_register_vcpu_init_cb(id, started);
    qemu_plugin_register_vcpu_tb_trans_cb(id, translated);
    return 0;
}
