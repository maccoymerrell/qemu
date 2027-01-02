/*
 * ChampSim Tracer offline tools: cst_decode
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// cst_decode prints a .cst container: objdump-style text, or one tsv row per fact for the
// validator and the referee, and with --verify-branch it cross-checks every recorded outcome.
// The bytes are read by cst_reader.h, the one reading of the wire every tool shares.
// PLAN 04 §4.2: "objdump-style text and a machine-readable `--format=tsv` for the validator;"
// PLAN 04 §4.2: "`--verify-branch` cross-checks each entry's outcome against the entry where its
// context resumes."
// PLAN 04 §0.4: "C++17, one translation unit per part, no C TUs beyond QEMU's own"

#include <cctype>
#include <csignal>
#include <cstdio>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "cst_reader.h"

namespace {

using cst::BlockView;
using cst::Cell;
using cst::EntryView;
using cst::Header;
using cst::InsnT;
using cst::Tmpl;
using cst::U512;

const char *const kUsage =
    "usage: cst_decode [--format=disasm|tsv] [--templates-only] [--verify-branch] [--strict]\n"
    "                  TRACE.cst\n"
    "\n"
    "Exit status: 0 read whole; 1 malformed trace (the cause is printed); 2 usage or I/O;\n"
    "3 --verify-branch found an outcome its continuation contradicts; 4 --strict found an\n"
    "execution that made more accesses than its template states (memop-over-max).\n"
    "\n"
    "--format=tsv: one row per fact, tab-separated, first column the row kind; strings escape\n"
    "tab, newline and backslash; numbers in decimal, addresses and values in 0x hex.\n"
    "  member      name tar_size data_size\n"
    "  budget      member slot bytes        (every byte of a member in exactly one slot)\n"
    "  header      field value\n"
    "  map         map value name\n"
    "  mappings    absent | page_shift n_leaves\n"
    "  leaf        k vaddr n_pages perms_hex ppage(empty: unknown)\n"
    "  template    id start_pc num_insns fall_through_pc symbol\n"
    "  insn        id i pc opcode branch_type flags_hex flag_names srcs dsts max_dep_loads\n"
    "              max_dep_stores imm(empty: none) size bytes_hex dep_flags_hex(empty: none)\n"
    "  dep         id i dst|store_data|load_addr|store_addr index mask_hex\n"
    "  target      id k pc\n"
    "  tprofile    id exec_cp exec_wp\n"
    "  tprofile_target id k taken_cp nottaken_cp taken_wp nottaken_wp\n"
    "  iprofile    id i memops_cp memops_wp pat_flags_hex lo_cp span_cp lo_wp span_wp\n"
    "  space       index root sig            (root, sig empty on a repeat sighting)\n"
    "  thread      id\n"
    // PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment
    // and wherever its registers change with no instruction to show it"
    "  regfile     thread k reg width value_hex   (k: the register's place in its record,\n"
    "              from 0)\n"
    "  devio_start id rw bytes block attr owner_thread owner_space (owner empty: unknown)\n"
    "  devio_stop  id\n"
    // PLAN format §4.2a: "The instruction count an entry contributes to the trace is
    // ``bb_stop - bb_start``, not ``num_insns``."
    "  entry       seq template thread space bb_start bb_stop bb_flags depth n_wp\n"
    "  wpblock     seq k template bb_start bb_stop bb_flags\n"
    "  fault       seq block j insn_index   (block -1: the correct-path entry; k: wp block k)\n"
    "  cell        seq block ipos pc FAMILY slot value_hex\n"
    "  iframe      seq ok\n"
    "  end         num_entries\n";

// --- small helpers -----------------------------------------------------------------------------

// PLAN format §Step3: "store (value → name) into encoding_maps[map_name]."
std::string hex64(uint64_t v)
{
    char buf[24];
    std::snprintf(buf, sizeof(buf), "0x%llx", (unsigned long long)v);
    return buf;
}

std::string escape(const std::string &s)
{
    std::string out;
    for (char c : s) {
        if (c == '\t') {
            out += "\\t";
        } else if (c == '\n') {
            out += "\\n";
        } else if (c == '\\') {
            out += "\\\\";
        } else {
            out += c;
        }
    }
    return out;
}

std::string bytes_hex(const std::vector<uint8_t> &b, const char *sep)
{
    std::string out;
    char buf[4];
    for (size_t i = 0; i < b.size(); i++) {
        std::snprintf(buf, sizeof(buf), "%02x", b[i]);
        out += (i ? sep : "");
        out += buf;
    }
    return out;
}

// The names of the bits of `value` that `map` names, joined by `sep`; unnamed bits in hex.
// PLAN format §Stability: "Readers MUST consider only the bits they recognise; an unrecognised
// bit being set is not by itself an error."
std::string bit_names(const cst::Maps &maps, const std::string &map, uint64_t value,
                      const char *sep)
{
    std::string out;
    uint64_t named = 0;
    auto m = maps.by_value.find(map);
    if (m != maps.by_value.end()) {
        for (const auto &e : m->second) {
            if (e.first && (value & e.first) == e.first) {
                out += (out.empty() ? "" : sep) + e.second;
                named |= e.first;
            }
        }
    }
    if (value & ~named) {
        out += (out.empty() ? "" : sep) + hex64(value & ~named);
    }
    return out;
}

// The canonical flags as their letters: CST_METAFLAGS_Z and CST_METAFLAGS_C read "ZC".
// PLAN format §2: "Each flag is resolved through the ``metaflags`` encoding map — the trace
// assigns the bit, a reader never assumes a position:"
std::string flag_letters(const cst::Maps &maps, uint64_t value)
{
    std::string out;
    auto m = maps.by_value.find("metaflags");
    if (m == maps.by_value.end()) {
        return out;
    }
    for (const auto &e : m->second) {
        if (e.first && (value & e.first) == e.first) {
            size_t cut = e.second.rfind('_');
            out += cut == std::string::npos ? e.second : e.second.substr(cut + 1);
        }
    }
    return out;
}

std::string reg_list(const cst::Maps &maps, const std::vector<uint8_t> &regs, const char *sep)
{
    std::string out;
    for (size_t i = 0; i < regs.size(); i++) {
        out += (i ? sep : "") + maps.must("reg", regs[i]);
    }
    return out;
}

// The cells of one executed position, by (family, slot).
using Cells = std::map<std::pair<int, int>, U512>;

std::map<uint32_t, Cells> by_position(const BlockView &b)
{
    std::map<uint32_t, Cells> out;
    for (const Cell &c : b.cells) {
        out[c.ipos][{c.fam, c.slot}] = c.v;
    }
    return out;
}

const U512 *get(const Cells &cells, int fam, int slot)
{
    auto it = cells.find({fam, slot});
    return it == cells.end() ? nullptr : &it->second;
}

// PLAN format §5: "A reader reconstructs the absolute successor as ``branch_pc +
// displacement``."
uint64_t branch_target(const InsnT &in, const U512 &disp)
{
    return in.pc + disp.l[0];
}

// The header fields every printer states, as (name, value) pairs.
std::vector<std::pair<std::string, std::string>> header_fields(const Header &h)
{
    char weight[40];
    std::snprintf(weight, sizeof(weight), "%.17g", h.simpoint_weight);
    return {
        {"magic", hex64(h.magic)},
        {"isa", std::to_string(h.isa)},
        {"flags", hex64(h.flags)},
        {"flag_names", bit_names(h.maps, "header_flag", h.flags, ",")},
        {"start_insn", std::to_string(h.start_insn)},
        {"warmup_insns", std::to_string(h.warmup_insns)},
        {"total_target_insns", std::to_string(h.total_target_insns)},
        {"simpoint_weight", weight},
        {"command", h.command},
        {"datetime", h.datetime},
        {"comment", h.comment},
        {"target_name", h.target_name},
        {"warmup_end_trace_insn_idx", std::to_string(h.warmup_end_trace_insn_idx)},
        {"num_templates", std::to_string(h.num_templates)},
    };
}

// --- tsv ---------------------------------------------------------------------------------------

// PLAN 04 §4.2: "objdump-style text and a machine-readable `--format=tsv` for the validator;"
class Tsv final : public cst::Visitor {
public:
    void member(const cst::Member &m, uint64_t data_size) override
    {
        row({"member", m.name, std::to_string(m.size), std::to_string(data_size)});
    }

    void budget(const std::string &member, const std::string &slot, uint64_t n) override
    {
        row({"budget", member, slot, std::to_string(n)});
    }

    void header(const Header &h) override
    {
        h_ = &h;
        for (const auto &f : header_fields(h)) {
            row({"header", f.first, escape(f.second)});
        }
        for (const auto &m : h.maps.by_value) {
            for (const auto &e : m.second) {
                row({"map", m.first, std::to_string(e.first), escape(e.second)});
            }
        }
    }

    // PLAN format §f: "A decoder reads the header (maps, trailer), then the templates member,
    // joining by ``template_id``"
    void dictionary(const std::map<uint64_t, Tmpl> &dict) override
    {
        for (const auto &e : dict) {
            tmpl(e.second);
        }
    }

    void mappings_absent() override { row({"mappings", "absent"}); }

    void mappings(uint8_t shift, const std::vector<cst::Leaf> &leaves) override
    {
        row({"mappings", std::to_string(shift), std::to_string(leaves.size())});
        for (size_t k = 0; k < leaves.size(); k++) {
            const cst::Leaf &l = leaves[k];
            row({"leaf", std::to_string(k), hex64(l.vpage << shift), std::to_string(l.n_pages),
                 hex64(l.perms), l.has_ppage ? hex64(l.ppage) : ""});
        }
    }

    void space(uint64_t index, bool first, uint64_t root, uint64_t sig) override
    {
        row({"space", std::to_string(index), first ? hex64(root) : "", first ? hex64(sig) : ""});
    }

    void thread(uint64_t id) override { row({"thread", std::to_string(id)}); }

    // A thread has a record for its file and one for each update of it, and a record is
    // rows with nothing between them: each row carries its register's place in its record,
    // so the row at place 0 is where a record begins.
    // PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment
    // and wherever its registers change with no instruction to show it"
    void regfile(uint64_t thread, const std::vector<cst::RegVal> &regs) override
    {
        for (size_t k = 0; k < regs.size(); k++) {
            const cst::RegVal &r = regs[k];
            std::vector<uint8_t> be(r.bytes.rbegin(), r.bytes.rend());
            row({"regfile", std::to_string(thread), std::to_string(k),
                 h_->maps.must("reg", r.reg), std::to_string(r.bytes.size()),
                 "0x" + bytes_hex(be, "")});
        }
    }

    void devio_start(const cst::Devio &d) override
    {
        bool exact = d.attr == 1;
        row({"devio_start", std::to_string(d.id), std::to_string(d.rw), std::to_string(d.bytes),
             std::to_string(d.block), std::to_string(d.attr),
             exact ? std::to_string(d.owner_thread) : "",
             exact ? std::to_string(d.owner_space) : ""});
    }

    void devio_stop(uint64_t id) override { row({"devio_stop", std::to_string(id)}); }

    // PLAN format §Step6: "Emit a CP body entry tagged (seq_num, cur_template_id,
    // prev_thread_id, prev_asid_index)"
    void entry(const EntryView &e) override
    {
        const BlockView &b = e.cp;
        row({"entry", std::to_string(e.seq), std::to_string(b.t->id), std::to_string(e.thread),
             std::to_string(e.space), std::to_string(b.bb_start), std::to_string(b.bb_stop),
             bit_names(h_->maps, "bb_flag", b.flags, ","), std::to_string(b.depth),
             std::to_string(e.wp.size())});
        block(e.seq, -1, b);
        for (size_t k = 0; k < e.wp.size(); k++) {
            const BlockView &w = e.wp[k];
            row({"wpblock", std::to_string(e.seq), std::to_string(k), std::to_string(w.t->id),
                 std::to_string(w.bb_start), std::to_string(w.bb_stop),
                 bit_names(h_->maps, "bb_flag", w.flags, ",")});
            block(e.seq, (long)k, w);
        }
    }

    void iframe(uint64_t seq) override { row({"iframe", std::to_string(seq), "ok"}); }
    void end(uint64_t n) override { row({"end", std::to_string(n)}); }

private:
    // A row is one write: its cells are gathered into a line, which is kept from row to row.
    // PLAN 01 §3.12: "Size, decode cost and decode memory are judged the same way."
    static void row(const std::vector<std::string> &cols)
    {
        static std::string line;

        line.clear();
        for (size_t i = 0; i < cols.size(); i++) {
            line += cols[i];
            line += i + 1 < cols.size() ? '\t' : '\n';
        }
        std::fwrite(line.data(), 1, line.size(), stdout);
    }

    // PLAN format §Step4: "Per-insn template descriptor (consumed from tmpl_section):"
    void tmpl(const Tmpl &t)
    {
        std::string id = std::to_string(t.id);
        row({"template", id, hex64(t.start_pc), std::to_string(t.num_insns),
             hex64(t.fall_through_pc), escape(t.symbol)});
        for (size_t i = 0; i < t.insns.size(); i++) {
            insn(id, i, t.insns[i]);
        }
        for (size_t k = 0; k < t.targets.size(); k++) {
            row({"target", id, std::to_string(k), hex64(t.targets[k])});
        }
        if (t.has_profile) {
            profile(id, t);
        }
    }

    void insn(const std::string &id, size_t i, const InsnT &in)
    {
        const cst::Maps &m = h_->maps;
        row({"insn", id, std::to_string(i), hex64(in.pc), m.must("opcode", in.opcode),
             m.must("branch_type", in.branch_type), hex64(in.flags),
             bit_names(m, "insn_flag", in.flags, ","), reg_list(m, in.src, ","),
             reg_list(m, in.dst, ","), std::to_string(in.max_loads),
             std::to_string(in.max_stores), in.has_imm ? std::to_string(in.imm) : "",
             std::to_string(in.bytes.size()), bytes_hex(in.bytes, ""),
             in.has_dep ? hex64(in.dep_flags) : ""});
        masks(id, i, "dst", in.dst_dep);
        masks(id, i, "store_data", in.store_data_dep);
        masks(id, i, "load_addr", in.load_addr_dep);
        masks(id, i, "store_addr", in.store_addr_dep);
    }

    // PLAN format §6: "bits [n_src, n_src + max_dep_loads) depends on load_data[i - n_src]"
    void masks(const std::string &id, size_t i, const char *kind, const std::vector<U512> &v)
    {
        for (size_t k = 0; k < v.size(); k++) {
            row({"dep", id, std::to_string(i), kind, std::to_string(k), cst::hex(v[k])});
        }
    }

    // PLAN format §Step4: "exec_cp : ULEB ; #times this BB ran, correct path"
    void profile(const std::string &id, const Tmpl &t)
    {
        row({"tprofile", id, std::to_string(t.exec_cp), std::to_string(t.exec_wp)});
        for (size_t k = 0; k < t.target_profile.size(); k++) {
            const cst::TargetProfile &p = t.target_profile[k];
            row({"tprofile_target", id, std::to_string(k), std::to_string(p.taken_cp),
                 std::to_string(p.nottaken_cp), std::to_string(p.taken_wp),
                 std::to_string(p.nottaken_wp)});
        }
        for (size_t i = 0; i < t.insn_profile.size(); i++) {
            const cst::InsnProfile &p = t.insn_profile[i];
            row({"iprofile", id, std::to_string(i), std::to_string(p.memops_cp),
                 std::to_string(p.memops_wp), hex64(p.pat_flags),
                 p.memops_cp ? hex64(p.lo_cp) : "", p.memops_cp ? hex64(p.span_cp) : "",
                 p.memops_wp ? hex64(p.lo_wp) : "", p.memops_wp ? hex64(p.span_wp) : ""});
        }
    }

    void block(uint64_t seq, long k, const BlockView &b)
    {
        std::string s = std::to_string(seq);
        std::string blk = std::to_string(k);
        for (size_t j = 0; j < b.faults.size(); j++) {
            row({"fault", s, blk, std::to_string(j), std::to_string(b.faults[j])});
        }
        for (const Cell &c : b.cells) {
            row({"cell", s, blk, std::to_string(c.ipos), hex64(b.t->insns[c.ipos].pc),
                 cst::fam_name(c.fam), std::to_string(c.slot), cst::hex(c.v)});
        }
    }

    const Header *h_ = nullptr;
};

// --- objdump-style text -------------------------------------------------------------------------

// PLAN 04 §4.2: "objdump-style text and a machine-readable `--format=tsv` for the validator;"
class Text final : public cst::Visitor {
public:
    explicit Text(bool templates_only) : templates_only_(templates_only) {}

    void header(const Header &h) override
    {
        h_ = &h;
        std::printf("; cst_decode disassembly\n");
        for (const auto &f : header_fields(h)) {
            std::printf("; %s=%s\n", f.first.c_str(), escape(f.second).c_str());
        }
    }

    void dictionary(const std::map<uint64_t, Tmpl> &dict) override
    {
        if (!templates_only_) {
            return;
        }
        std::map<uint64_t, std::vector<uint64_t>> revisions;
        for (const auto &e : dict) {
            const Tmpl &t = e.second;
            std::printf("\nBB%llu 0x%llx %s\n", (unsigned long long)t.id,
                        (unsigned long long)t.start_pc, t.symbol.c_str());
            profile(t, "");
            for (size_t i = 0; i < t.insns.size(); i++) {
                std::printf("%s\n", insn_line(t, i, nullptr).c_str());
            }
            revisions[t.start_pc].push_back(t.id);
        }
        revision_list(revisions);
    }

    void mappings_absent() override { std::printf("; mappings absent\n"); }

    // PLAN format §h: "perms u8 bit0 R, bit1 W, bit2 X, bit3 user-accessible"
    void mappings(uint8_t shift, const std::vector<cst::Leaf> &leaves) override
    {
        std::printf("; mappings page_shift=%u leaves=%zu\n", shift, leaves.size());
        for (const cst::Leaf &l : leaves) {
            std::printf(";   vaddr=0x%llx pages=%llu perms=%s",
                        (unsigned long long)(l.vpage << shift),
                        (unsigned long long)l.n_pages, perms(l.perms).c_str());
            if (l.has_ppage) {
                std::printf(" ppage=0x%llx", (unsigned long long)l.ppage);
            }
            std::printf("\n");
        }
    }

    void space(uint64_t index, bool first, uint64_t root, uint64_t sig) override
    {
        space_ = index;
        if (first) {
            std::printf("; space %llu root=0x%llx sig=0x%llx\n", (unsigned long long)index,
                        (unsigned long long)root, (unsigned long long)sig);
        }
    }

    void thread(uint64_t) override { switched_ = true; }

    void regfile(uint64_t thread, const std::vector<cst::RegVal> &regs) override
    {
        std::printf("; REGFILE tid=%llu n=%zu\n", (unsigned long long)thread, regs.size());
        for (const cst::RegVal &r : regs) {
            std::vector<uint8_t> be(r.bytes.rbegin(), r.bytes.rend());
            std::printf(";   %%%s=0x%s/w%zu\n", reg(r.reg).c_str(), bytes_hex(be, "").c_str(),
                        r.bytes.size());
        }
    }

    // PLAN format §Step6: "A STOP correlates to its START by request_id and inherits that
    // START's owner."
    void devio_start(const cst::Devio &d) override
    {
        static const char *const rw[] = {"read", "write", "flush"};
        std::printf("; DEVIO START req=%llu %s bytes=%llu block=%llu", (unsigned long long)d.id,
                    rw[d.rw], (unsigned long long)d.bytes, (unsigned long long)d.block);
        if (d.attr == 1) {
            std::printf(" (thread=%llu space=%llu attr=exact)\n",
                        (unsigned long long)d.owner_thread, (unsigned long long)d.owner_space);
        } else {
            std::printf(" (owner unknown)\n");
        }
    }

    void devio_stop(uint64_t id) override
    {
        std::printf("; DEVIO STOP req=%llu\n", (unsigned long long)id);
    }

    void entry(const EntryView &e) override
    {
        separator(e);
        profile(*e.cp.t, "; ");
        body(e.cp);
        for (size_t k = 0; k < e.wp.size(); k++) {
            const BlockView &w = e.wp[k];
            std::printf("; ..... wp[%zu] BB %llu n_insns=%llu%s%s -----\n", k,
                        (unsigned long long)w.t->id, (unsigned long long)w.t->num_insns,
                        range(w).c_str(), status(w).c_str());
            body(w);
        }
        switched_ = false;
    }

    void iframe(uint64_t seq) override
    {
        std::printf("; IFRAME seq=%llu ok\n", (unsigned long long)seq);
    }

    void end(uint64_t n) override { std::printf("; END entries=%llu\n", (unsigned long long)n); }

private:
    std::string reg(uint8_t r) const
    {
        std::string n = h_->maps.must("reg", r);
        std::string out = n.compare(0, 4, "REG_") == 0 ? n.substr(4) : n;
        for (char &c : out) {
            c = (char)std::tolower((unsigned char)c);
        }
        return out;
    }

    // PLAN format §h: "perms u8 bit0 R, bit1 W, bit2 X, bit3 user-accessible"
    static std::string perms(uint8_t p)
    {
        std::string s = "----";
        const char names[] = "rwxu";
        for (int i = 0; i < 4; i++) {
            if (p & (1 << i)) {
                s[i] = names[i];
            }
        }
        return s;
    }

    static std::string range(const BlockView &b)
    {
        if (b.bb_start == 0 && b.bb_stop == b.t->num_insns) {
            return "";
        }
        char buf[64];
        std::snprintf(buf, sizeof(buf), " range=[%llu,%llu)", (unsigned long long)b.bb_start,
                      (unsigned long long)b.bb_stop);
        return buf;
    }

    std::string status(const BlockView &b) const
    {
        std::string s;
        for (uint64_t j : b.faults) {
            s += (s.empty() ? " status=FAULT@insn" : ",") + std::to_string(j);
        }
        uint64_t f = b.flags;
        if (f) {
            s += " flags=" + bit_names(h_->maps, "bb_flag", f, ",");
        }
        return s;
    }

    void separator(const EntryView &e) const
    {
        const BlockView &b = e.cp;
        std::printf("; ----- BB %llu entry pc=0x%llx insns=%llu seq=%llu tid=%llu space=%llu%s",
                    (unsigned long long)b.t->id, (unsigned long long)b.t->start_pc,
                    (unsigned long long)b.t->num_insns, (unsigned long long)e.seq,
                    (unsigned long long)e.thread, (unsigned long long)e.space,
                    switched_ ? " (thread_switch)" : "");
        if (b.depth) {
            std::printf(" fault_depth=%llu", (unsigned long long)b.depth);
        }
        std::printf("%s%s%s -----\n", range(b).c_str(), status(b).c_str(),
                    outcome(b).c_str());
    }

    // PLAN format §5.6: "a decoder MUST NOT read the two cells for it."
    static std::string outcome(const BlockView &b)
    {
        if (b.t->term < 0) {
            return "";
        }
        uint32_t i = (uint32_t)b.t->term;
        std::map<uint32_t, Cells> cells = by_position(b);
        const U512 *taken = cells.count(i) ? get(cells[i], cst::F_BRANCH_TAKEN, 0) : nullptr;
        const U512 *disp = cells.count(i) ? get(cells[i], cst::F_BRANCH_TARGET, 0) : nullptr;
        if (!taken || !disp) {
            return "";
        }
        return std::string(" branch=") + (taken->l[0] ? "taken" : "not-taken") + " target=" +
               hex64(branch_target(b.t->insns[i], *disp));
    }

    // PLAN format §Step4: "exec_cp : ULEB ; #times this BB ran, correct path"
    void profile(const Tmpl &t, const char *lead) const
    {
        if (!t.has_profile) {
            return;
        }
        std::printf("%sprofile: exec_cp=%llu exec_wp=%llu\n", lead,
                    (unsigned long long)t.exec_cp, (unsigned long long)t.exec_wp);
        for (size_t k = 0; k < t.target_profile.size(); k++) {
            const cst::TargetProfile &p = t.target_profile[k];
            std::printf("%starget[%zu]: pc=0x%llx taken_cp=%llu nottaken_cp=%llu taken_wp=%llu"
                        " nottaken_wp=%llu\n", lead, k, (unsigned long long)t.targets[k],
                        (unsigned long long)p.taken_cp, (unsigned long long)p.nottaken_cp,
                        (unsigned long long)p.taken_wp, (unsigned long long)p.nottaken_wp);
        }
    }

    void body(const BlockView &b) const
    {
        std::map<uint32_t, Cells> cells = by_position(b);
        for (uint64_t i = b.bb_start; i < b.bb_stop; i++) {
            std::printf("%s\n", insn_line(*b.t, i, &cells[(uint32_t)i]).c_str());
        }
    }

    std::string insn_line(const Tmpl &t, size_t i, const Cells *cells) const
    {
        const InsnT &in = t.insns[i];
        char head[64];
        std::snprintf(head, sizeof(head), "0x%012llx", (unsigned long long)in.pc);
        std::string line = head;
        line += t.symbol.empty() ? ": " : " <" + t.symbol + ">: ";
        std::string bytes = bytes_hex(in.bytes, " ");
        line += bytes + std::string(bytes.size() < 24 ? 24 - bytes.size() : 1, ' ');
        std::string op = h_->maps.must("opcode", in.opcode);
        line += (op.compare(0, 7, "GEN_OP_") == 0 ? op.substr(7) : op) + "  ";
        line += operands(in, cells);
        if (cells) {
            line += memops(*cells) + branch(in, *cells);
        }
        line += prof(t, i);
        return line;
    }

    // PLAN format §5.4: "register identities remain in the template's ``src_regs`` array,
    // but source values are not emitted on the wire"
    std::string operands(const InsnT &in, const Cells *cells) const
    {
        std::string s;
        for (size_t k = 0; k < in.src.size(); k++) {
            s += (k ? ", %" : "%") + reg(in.src[k]);
        }
        if (in.has_imm) {
            s += (in.src.empty() ? "$" : ", $") + std::to_string(in.imm);
        }
        s += " ->";
        for (size_t k = 0; k < in.dst.size(); k++) {
            s += (k ? ", %" : " %") + reg(in.dst[k]);
            const U512 *v = cells ? get(*cells, cst::F_DST_REG, (int)k) : nullptr;
            const U512 *w = cells ? get(*cells, cst::F_DST_REG_WIDTH, (int)k) : nullptr;
            if (v) {
                s += "[" + cst::hex(*v) + "/w" + std::to_string(w ? w->l[0] : 0) + "]";
            }
        }
        const U512 *mf = cells ? get(*cells, cst::F_METAFLAGS, 0) : nullptr;
        if (mf) {
            std::string f = flag_letters(h_->maps, mf->l[0]);
            s += ", %mflags[" + (f.empty() ? std::string("-") : f) + "]";
        }
        return s;
    }

    // PLAN format §5.1: "``LOAD_ADDR{k}`` for ``k ≥ N_LOADS`` is meaningless"
    static std::string memops(const Cells &c)
    {
        std::string s;
        for (int load = 1; load >= 0; load--) {
            const U512 *n = get(c, load ? cst::F_N_LOADS : cst::F_N_STORES, 0);
            for (uint64_t k = 0; n && k < n->l[0]; k++) {
                s += memop(c, load, (int)k);
            }
        }
        return s;
    }

    // PLAN format §5.3.1: "paddr = ppage | (vaddr & PPAGE_OFFSET_MASK) PPAGE_OFFSET_MASK =
    // 0xFFF"
    static std::string memop(const Cells &c, int load, int k)
    {
        const U512 *a = get(c, load ? cst::F_LOAD_ADDR : cst::F_STORE_ADDR, k);
        const U512 *d = get(c, load ? cst::F_LOAD_DATA : cst::F_STORE_DATA, k);
        const U512 *z = get(c, load ? cst::F_LOAD_SIZE : cst::F_STORE_SIZE, k);
        const U512 *p = get(c, load ? cst::F_LOAD_PPAGE : cst::F_STORE_PPAGE, k);
        std::string s = load ? "  ld(" : "  st(";
        s += (a ? cst::hex(*a) : "?") + ")";
        if (d && z) {
            s += "=" + cst::hex(*d) + "/w" + std::to_string(z->l[0]);
        }
        if (p && a) {
            s += " pa=" + hex64(p->l[0] | (a->l[0] & 0xfff));
        }
        return s;
    }

    static std::string branch(const InsnT &in, const Cells &c)
    {
        const U512 *taken = get(c, cst::F_BRANCH_TAKEN, 0);
        const U512 *disp = get(c, cst::F_BRANCH_TARGET, 0);
        if (!taken || !disp) {
            return "";
        }
        return "  # " + hex64(branch_target(in, *disp)) + (taken->l[0] ? " taken" : " not-taken");
    }

    std::string prof(const Tmpl &t, size_t i) const
    {
        if (!t.has_profile || (!t.insn_profile[i].memops_cp && !t.insn_profile[i].memops_wp)) {
            return "";
        }
        const cst::InsnProfile &p = t.insn_profile[i];
        char buf[192];
        std::snprintf(buf, sizeof(buf), "  prof: memops_cp=%llu memops_wp=%llu pat=0x%x",
                      (unsigned long long)p.memops_cp, (unsigned long long)p.memops_wp,
                      p.pat_flags);
        std::string s = buf;
        if (p.memops_cp) {
            s += " cp=[" + hex64(p.lo_cp) + "-" + hex64(p.lo_cp + p.span_cp) + "]";
        }
        if (p.memops_wp) {
            s += " wp=[" + hex64(p.lo_wp) + "-" + hex64(p.lo_wp + p.span_wp) + "]";
        }
        return s;
    }

    // PLAN format §Step0: "A self-modified block emits multiple templates that share a
    // ``start_pc`` but differ in ``template_id`` and bytes"
    static void revision_list(const std::map<uint64_t, std::vector<uint64_t>> &revisions)
    {
        bool any = false;
        for (const auto &r : revisions) {
            if (r.second.size() < 2) {
                continue;
            }
            std::printf(any ? "" : "\nREVISIONS\n---------\n");
            any = true;
            std::printf("0x%llx: %zu revisions:", (unsigned long long)r.first, r.second.size());
            for (uint64_t id : r.second) {
                std::printf(" BB%llu", (unsigned long long)id);
            }
            std::printf("\n");
        }
    }

    bool templates_only_;
    const Header *h_ = nullptr;
    uint64_t space_ = 0;
    bool switched_ = false;
};

// --- --verify-branch ---------------------------------------------------------------------------

// PLAN format §5.6: "the target against the entry where the context resumes the target's
// instruction stream."
// PLAN format §5.6: "A pair whose adjacent record does not carry the target is deferred only when
// the trace positively signals the diversion"
class Verify final : public cst::Visitor {
public:
    void header(const Header &h) override
    {
        h_ = &h;
        cond_ = h.maps.mask("insn_flag", "CST_INSN_FLAG_BRANCH_COND");
        system_ = h.maps.mask("insn_flag", "CST_INSN_FLAG_SYSTEM");
        unresolved_ = h.maps.mask("bb_flag", "CST_BB_FLAG_BRANCH_UNRESOLVED");
    }

    void entry(const EntryView &e) override
    {
        Context &c = contexts_[{e.thread, e.space}];
        const BlockView &b = e.cp;
        uint64_t resume = b.t->insns[b.bb_start].pc;
        if (c.deferred.erase(resume)) {
            resumed_++;
        }
        if (c.pending) {
            successor(c, e, resume);
        }
        c.pending = false;
        std::optional<uint64_t> target = resolved(e.seq, b);
        if (target) {
            c.pending = true;
            c.target = *target;
            c.from = e.seq;
            c.depth = b.depth;
            c.system = is_system(b);
        }
        chain(e);
    }

    // PLAN format §5.6: "direction against the encoded target itself (``taken == (target !=
    // fall_through_pc)``, unconditional terminators forced taken)"
    int report() const
    {
        uint64_t never = 0;
        for (const auto &c : contexts_) {
            never += c.second.deferred.size();
        }
        std::fprintf(stderr, "; verify-branch: checked=%llu mismatches=%llu deferred=%llu "
                     "resumed=%llu "
                    "never_resumed=%llu wp_checked=%llu\n", (unsigned long long)checked_,
                    (unsigned long long)mismatches_, (unsigned long long)deferred_,
                    (unsigned long long)resumed_, (unsigned long long)never,
                    (unsigned long long)wp_checked_);
        return mismatches_ ? 3 : 0;
    }

private:
    // PLAN format §5.6: "and the deferred target must then be matched by a later entry of
    // the same context"
    struct Context {
        bool pending = false;
        uint64_t target = 0;
        uint64_t from = 0;
        uint64_t depth = 0;
        bool system = false;
        std::set<uint64_t> deferred;
    };

    bool is_system(const BlockView &b) const
    {
        return (b.t->insns[b.bb_start].flags & system_) != 0;
    }

    // PLAN format §5.6: "Every deferral is tallied by signal with its resumed / corroborated
    // / never-resumed split"
    void successor(Context &c, const EntryView &e, uint64_t resume)
    {
        const BlockView &b = e.cp;
        checked_++;
        if (resume == c.target) {
            return;
        }
        bool signalled = b.depth != c.depth || b.bb_start != 0 || is_system(b) != c.system ||
                         b.depth > 0 || c.depth > 0;
        if (signalled) {
            deferred_++;
            c.deferred.insert(c.target);
            return;
        }
        mismatches_++;
        std::fprintf(stderr, "; verify-branch: entry %llu went to 0x%llx; entry %llu of its "
                     "context "
                    "resumes at 0x%llx\n", (unsigned long long)c.from,
                    (unsigned long long)c.target, (unsigned long long)e.seq,
                    (unsigned long long)resume);
    }

    // The block's outcome when its range reaches the terminator and it is resolved; the
    // direction is checked here.
    std::optional<uint64_t> resolved(uint64_t seq, const BlockView &b)
    {
        const Tmpl &t = *b.t;
        if (t.term < 0 || (uint64_t)t.term >= b.bb_stop || (b.flags & unresolved_)) {
            return std::nullopt;
        }
        std::map<uint32_t, Cells> cells = by_position(b);
        const U512 *taken = get(cells[(uint32_t)t.term], cst::F_BRANCH_TAKEN, 0);
        const U512 *disp = get(cells[(uint32_t)t.term], cst::F_BRANCH_TARGET, 0);
        if (!taken || !disp) {
            return std::nullopt;
        }
        const InsnT &in = t.insns[(size_t)t.term];
        uint64_t target = branch_target(in, *disp);
        if (!direction_ok(in, taken->l[0] != 0, target == t.fall_through_pc)) {
            mismatches_++;
            std::fprintf(stderr, "; verify-branch: entry %llu: direction %s with target 0x%llx "
                        "(fall-through 0x%llx)\n", (unsigned long long)seq,
                        taken->l[0] ? "taken" : "not-taken", (unsigned long long)target,
                        (unsigned long long)t.fall_through_pc);
        }
        return target;
    }

    // PLAN format §5.6: "derive by look-ahead as ``taken == (target != fall_through_pc)``,
    // with an unconditional terminator always taken"
    bool direction_ok(const InsnT &in, bool taken, bool to_fall_through) const
    {
        if (!to_fall_through) {
            return taken;
        }
        if (in.flags & cond_) {
            return true;                    // a coincident edge: the wire's direction stands
        }
        const std::string &kind = h_->maps.must("branch_type", in.branch_type);
        bool forced = kind == "BRANCH_DIRECT" || kind == "BRANCH_INDIRECT" ||
                      kind == "BRANCH_ERET";
        return forced ? taken : !taken;
    }

    // PLAN format §5.6: "Non-final WP blocks are cross-checked in-chain against the next chain
    // block's ``start_pc``"
    void chain(const EntryView &e)
    {
        for (size_t k = 0; k + 1 < e.wp.size(); k++) {
            std::optional<uint64_t> target = resolved(e.seq, e.wp[k]);
            const BlockView &next = e.wp[k + 1];
            uint64_t resume = next.t->insns[next.bb_start].pc;
            if (!target) {
                continue;
            }
            wp_checked_++;
            if (*target != resume) {
                mismatches_++;
                std::fprintf(stderr, "; verify-branch: entry %llu wp[%zu] went to 0x%llx; wp[%zu] "
                            "starts at 0x%llx\n", (unsigned long long)e.seq, k,
                            (unsigned long long)*target, k + 1, (unsigned long long)resume);
            }
        }
    }

    const Header *h_ = nullptr;
    uint64_t cond_ = 0;
    uint64_t system_ = 0;
    uint64_t unresolved_ = 0;
    std::map<std::pair<uint64_t, uint64_t>, Context> contexts_;
    uint64_t checked_ = 0;
    uint64_t mismatches_ = 0;
    uint64_t deferred_ = 0;
    uint64_t resumed_ = 0;
    uint64_t wp_checked_ = 0;
};

// PLAN 03 §T11: "consume the container; they never run in-process"
// Hand every call to each of several visitors, in order.
class Fan final : public cst::Visitor {
public:
    std::vector<cst::Visitor *> to;

    void member(const cst::Member &m, uint64_t n) override { each([&](V *v) { v->member(m, n); }); }
    void budget(const std::string &m, const std::string &s, uint64_t n) override
    {
        each([&](V *v) { v->budget(m, s, n); });
    }
    void header(const Header &h) override { each([&](V *v) { v->header(h); }); }
    void dictionary(const std::map<uint64_t, Tmpl> &d) override
    {
        each([&](V *v) { v->dictionary(d); });
    }
    void mappings_absent() override { each([&](V *v) { v->mappings_absent(); }); }
    void mappings(uint8_t s, const std::vector<cst::Leaf> &l) override
    {
        each([&](V *v) { v->mappings(s, l); });
    }
    void space(uint64_t i, bool f, uint64_t r, uint64_t s) override
    {
        each([&](V *v) { v->space(i, f, r, s); });
    }
    void thread(uint64_t id) override { each([&](V *v) { v->thread(id); }); }
    void regfile(uint64_t t, const std::vector<cst::RegVal> &r) override
    {
        each([&](V *v) { v->regfile(t, r); });
    }
    void devio_start(const cst::Devio &d) override { each([&](V *v) { v->devio_start(d); }); }
    void devio_stop(uint64_t id) override { each([&](V *v) { v->devio_stop(id); }); }
    void entry(const EntryView &e) override { each([&](V *v) { v->entry(e); }); }
    void iframe(uint64_t s) override { each([&](V *v) { v->iframe(s); }); }
    void end(uint64_t n) override { each([&](V *v) { v->end(n); }); }

private:
    using V = cst::Visitor;

    template <typename F> void each(F f)
    {
        for (V *v : to) {
            f(v);
        }
    }
};

struct Args {
    bool tsv = false;
    bool templates_only = false;
    bool verify = false;
    bool strict = false;
    std::string path;
};

// PLAN 04 §4.2: "`--verify-branch` cross-checks each entry's outcome against the entry
// where its context resumes."
Args parse(int argc, char **argv)
{
    Args a;
    for (int i = 1; i < argc; i++) {
        std::string s = argv[i];
        if (s == "--format=tsv") {
            a.tsv = true;
        } else if (s == "--format=disasm") {
            a.tsv = false;
        } else if (s == "--templates-only") {
            a.templates_only = true;
        } else if (s == "--verify-branch") {
            a.verify = true;
        } else if (s == "--strict") {
            // PLAN format §5.2: "the executions it then performs are reported by the
            // impossible-attribution oracle"
            a.strict = true;
        } else if (s == "--help" || s == "-h") {
            std::fputs(kUsage, stdout);
            std::exit(0);
        } else if (s.compare(0, 1, "-") == 0 || !a.path.empty()) {
            std::fputs(kUsage, stderr);
            std::exit(2);
        } else {
            a.path = s;
        }
    }
    if (a.path.empty()) {
        std::fputs(kUsage, stderr);
        std::exit(2);
    }
    return a;
}

} // namespace

// PLAN 04 §0.4: "C++17, one translation unit per part, no C TUs beyond QEMU's own"
int main(int argc, char **argv)
{
    cst::tool_name() = "cst_decode";
    Args a = parse(argc, argv);
    std::signal(SIGPIPE, SIG_IGN);
    static char out[1 << 20];
    std::setvbuf(stdout, out, _IOFBF, sizeof(out));
    Tsv tsv;
    Text text(a.templates_only);
    Verify verify;
    Fan fan;
    fan.to.push_back(a.tsv ? (cst::Visitor *)&tsv : (cst::Visitor *)&text);
    if (a.verify) {
        fan.to.push_back(&verify);
    }
    // PLAN format §5.2: "the executions it then performs are reported by the
    // impossible-attribution oracle"
    cst::OverMax over;
    if (a.strict) {
        fan.to.push_back(&over);
    }
    cst::Reader reader(a.path, fan, a.templates_only);
    reader.run();
    int status = a.verify ? verify.report() : 0;
    if (a.strict && !over.report(stderr) && status == 0) {
        status = 4;
    }
    if (std::fflush(stdout) != 0 || std::ferror(stdout)) {
        return 2;
    }
    return status;
}
