/*
 * PLAN 04 §1.1: "`Insn`, `Template`, `TemplateStore`, `VcpuDecode`, `translate`, the history
 * update"
 *
 * ChampSim Tracer, part T2: the template builder and the template store
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "champsim_tracer_template.h"

#include <algorithm>
#include <cstring>
#include <mutex>

#include "champsim_tracer_window.h"

namespace champsim_tracer {

namespace {

// The registers of one direction, each under its generic id.
// PLAN 03 §T2: "generic register id (01 §3.4); width and extent as decoded"
std::vector<RegRef> generic_regs(const RegMap &regs, const ::RegRef *stated, size_t n)
{
    std::vector<RegRef> out;

    out.reserve(n);
    for (size_t i = 0; i < n; i++) {
        out.push_back(RegRef{ static_cast<uint8_t>(regs.generic(stated[i])), stated[i].width,
                              stated[i].extent });
    }
    return out;
}

// The place of register `id` among `regs`, or -1 where it is not one of them.
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
int16_t place_of(const std::vector<RegRef> &regs, GenericRegId id)
{
    for (size_t i = 0; i < regs.size(); i++) {
        if (regs[i].id == id) {
            return static_cast<int16_t>(i);
        }
    }
    return -1;
}

template <typename T> std::vector<T> copied(const T *from, size_t n)
{
    return from != nullptr ? std::vector<T>(from, from + n) : std::vector<T>();
}

// PLAN 03 §T2: "the dependency map and its positions, as P1 delivers them"
Dep copied_dep(const InsnFacts &facts)
{
    size_t limbs = facts.dep.limbs;
    Dep dep;

    dep.limbs = facts.dep.limbs;
    dep.dst_dep = copied(facts.dep.dst_dep, facts.n_dst * limbs);
    dep.store_data_dep = copied(facts.dep.store_data_dep, facts.n_stores * limbs);
    dep.load_addr_dep = copied(facts.dep.load_addr_dep, facts.n_loads * limbs);
    dep.store_addr_dep = copied(facts.dep.store_addr_dep, facts.n_stores * limbs);
    return dep;
}

// What the value `insn` writes to the stack pointer is made of (`SpWrite`).  An instruction
// that does not read the stack pointer takes the value from the frame pointer or from
// elsewhere.  One that reads it moves it along its stack, unless its dependency map says the
// value written is a load's and not the register's own: then the register only addressed the
// memory the value was read from.  A map that says nothing of the write leaves it a move along
// the stack.
// PLAN 03 §P1: "bits index src[], then load positions, then imm"
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
SpWrite sp_write_of(const Insn &insn)
{
    const int16_t read = place_of(insn.src, REG_SP);
    const Dep &dep = insn.dep;

    if (insn.sp_dst < 0) {
        return SpWrite::NONE;
    }
    if (read < 0) {
        return place_of(insn.src, REG_FP_REG) < 0 ? SpWrite::LOAD : SpWrite::FRAME;
    }
    if (dep.dst_dep.size() < (size_t(insn.sp_dst) + 1) * dep.limbs) {
        return SpWrite::ALONG;
    }
    const uint64_t *mask = dep.dst_dep.data() + size_t(insn.sp_dst) * dep.limbs;
    const auto names = [&](size_t bit) {
        return bit / 64 < dep.limbs && ((mask[bit / 64] >> (bit % 64)) & 1) != 0;
    };
    bool loaded = false;

    for (size_t load = 0; load < insn.n_loads; load++) {
        loaded = loaded || names(insn.src.size() + load);
    }
    return loaded && !names(size_t(read)) ? SpWrite::STACKED : SpWrite::ALONG;
}

// One instruction as the plugin keeps it: the facts of 03 P1, the word as its opcode (T1), the
// registers under their generic ids.
// PLAN 03 §T2: "Append `f` as an `Insn` (`opcode = Vocab[f.word]`) to the template"
Insn decoded_insn(const RegMap &regs, const InsnFacts &facts, const char *symbol)
{
    Insn insn;

    insn.pc = facts.pc;
    insn.bytes.assign(facts.bytes, facts.bytes + facts.len);
    insn.opcode = Vocab::lookup(facts.word);
    insn.undefined = std::strcmp(facts.word, QEMU_PLUGIN_WORD_UNDEFINED) == 0;
    insn.atomic = Vocab::atomic(facts.word);
    insn.kind = static_cast<Kind>(facts.kind);
    insn.flags = facts.flags;
    insn.has_static_target = facts.has_static_target;
    insn.static_target = facts.static_target;
    insn.delay_slot = facts.delay_slot;
    // Which branches have a delay slot is the decode statement's: the compact forms have none.
    // PLAN 03 §T2: "MIPS branches and jumps have one; traps, syscalls and exception returns"
    insn.slot_follows = facts.slot_follows;
    insn.src = generic_regs(regs, facts.src, facts.n_src);
    insn.dst = generic_regs(regs, facts.dst, facts.n_dst);
    insn.sp_dst = place_of(insn.dst, REG_SP);
    // An immediate the decode did not state has no value: where it would stand is whatever an
    // earlier instruction left there.
    insn.has_imm = facts.has_imm;
    insn.imm = facts.has_imm ? facts.imm : 0;
    insn.n_loads = facts.n_loads;
    insn.n_stores = facts.n_stores;
    insn.dep = copied_dep(facts);
    insn.sp_write = sp_write_of(insn);
    if (facts.vec != nullptr) {
        insn.has_vec = true;
        insn.vec.elem_width = facts.vec->elem_width;
        insn.vec.lane_parallel = facts.vec->lane_parallel;
        insn.vec.lanes_per_operand = copied(facts.vec->lanes_per_operand,
                                            size_t(facts.vec->n_operands));
        insn.vec.pos_operand = copied(facts.vec->pos_operand,
                                      size_t(facts.n_loads) + facts.n_stores);
    }
    insn.symbol = symbol;
    return insn;
}

bool same_regs(const std::vector<RegRef> &a, const std::vector<RegRef> &b)
{
    return std::equal(a.begin(), a.end(), b.begin(), b.end(),
                      [](const RegRef &x, const RegRef &y) {
                          return x.id == y.id && x.width == y.width && x.extent == y.extent;
                      });
}

// Whether two decodes at one PC are one instruction: the same bytes, and the same stated of
// them.  The bytes alone do not say it.  The CPU decodes them in the mode it is in, and in
// another mode the same bytes are another instruction: an operand of another size, a far jump
// that may switch tasks where tasks exist.  The emulator's callback for an execution brings
// what its own decode stated, so each decode is an instruction of its own here.
// PLAN 02 §1.7: "revision again; a record names the bytes that executed"
bool same_decode(const Insn &a, const Insn &b)
{
    return a.bytes == b.bytes && a.opcode == b.opcode && a.undefined == b.undefined &&
           a.atomic == b.atomic && a.kind == b.kind && a.flags == b.flags &&
           a.has_static_target == b.has_static_target && a.static_target == b.static_target &&
           a.delay_slot == b.delay_slot && a.slot_follows == b.slot_follows &&
           same_regs(a.src, b.src) && same_regs(a.dst, b.dst) &&
           a.has_imm == b.has_imm && a.imm == b.imm &&
           a.n_loads == b.n_loads && a.n_stores == b.n_stores &&
           a.dep.limbs == b.dep.limbs && a.dep.dst_dep == b.dep.dst_dep &&
           a.dep.store_data_dep == b.dep.store_data_dep &&
           a.dep.load_addr_dep == b.dep.load_addr_dep &&
           a.dep.store_addr_dep == b.dep.store_addr_dep &&
           a.has_vec == b.has_vec && a.vec.elem_width == b.vec.elem_width &&
           a.vec.lane_parallel == b.vec.lane_parallel &&
           a.vec.lanes_per_operand == b.vec.lanes_per_operand &&
           a.vec.pos_operand == b.vec.pos_operand;
}

// PLAN 03 §T2: "of insns' bytes; survives when insns are dropped (memory limit)"
uint64_t hash_of(const Template &tmpl)
{
    uint64_t hash = 0xcbf29ce484222325ull;      // FNV-1a, 64 bits

    for (const Insn *insn : tmpl.insns) {
        for (uint8_t byte : insn->bytes) {
            hash = (hash ^ byte) * 0x100000001b3ull;
        }
    }
    return hash;
}

// 03 T2.1 in each open segment's store, for the instructions of one decode: the templates that
// expect an instruction's PC take what the log now holds from it on.
// PLAN 03 §T2: "If `VcpuDecode.open` exists and `f.pc == open.next_pc()`"
//
// No template is made here.  A block begins at a branch target, and a translation begins
// wherever the emulator began translating: at the rest of a block a fault cut, at the second page
// of a block, at code translated again, all of them the middle of a block.  Nor is a block a
// translation holds one that runs: the segment may close, or its gate be off, before it does,
// and a template's id says it executed.  T3 makes the template where an entry first names the
// block, from the log (find_or_create).
// PLAN 02 §0: "the instructions from a branch target up to and including the"
// PLAN 01 §3.2: "every *true basic block* the program ran (branch target → next branch)"
void place(const std::vector<const Insn *> &decoded)
{
    Tracer &state = tracer();

    for (std::unique_ptr<Segment> &segment : state.segments) {
        for (const Insn *insn : decoded) {
            segment->store.resume(insn->pc, state.decoded);
        }
    }
}

// The target's registers under their generic ids, made once the target's name is known.
const RegMap &reg_map()
{
    static const RegMap regs(tracer().target_name.c_str());

    return regs;
}

} // namespace

const Insn *Decoded::put(Insn &&insn)
{
    std::vector<Insn *> &list = at[insn.pc];
    auto same = std::find_if(list.begin(), list.end(), [&insn](const Insn *known) {
        return same_decode(*known, insn);
    });

    // Where another decode was the most recent here, a block that runs through this PC may run
    // on to where nothing was decoded yet.
    // PLAN 02 §1.7: "Changed bytes under a block's start PC mint a new revision of that block"
    if (!list.empty() && same != list.begin()) {
        changes++;
    }
    if (same != list.end()) {
        // the instruction may have been decoded first for a block that runs into it
        if ((*same)->symbol == nullptr) {
            (*same)->symbol = insn.symbol;
        }
        std::rotate(list.begin(), same, same + 1);
    } else {
        insns.push_back(std::move(insn));
        list.insert(list.begin(), &insns.back());
    }
    return list.front();
}

const Insn *Decoded::reach(const Insn *insn) const
{
    while (!insn->ends_block()) {
        const Insn *next = newest(insn->next_pc(), insn->slot_follows);

        if (next == nullptr) {
            break;
        }
        insn = next;
    }
    return insn;
}

const Insn *Decoded::newest(uint64_t pc, bool slot) const
{
    auto found = at.find(pc);

    if (found == at.end()) {
        return nullptr;
    }
    auto held = std::find_if(found->second.begin(), found->second.end(),
                             [slot](const Insn *insn) { return insn->delay_slot == slot; });
    return held != found->second.end() ? *held : nullptr;
}

bool Template::complete() const
{
    return !insns.empty() && insns.back()->ends_block();
}

uint64_t Template::next_pc() const
{
    return insns.empty() ? start_pc : insns.back()->next_pc();
}

uint64_t Template::fall_through_pc() const
{
    return next_pc();
}

const Insn *Template::terminator() const
{
    auto first = std::find_if(insns.begin(), insns.end(),
                              [](const Insn *insn) { return insn->kind != KIND_NONE; });
    return first != insns.end() ? *first : nullptr;
}

// The template under the PCs it expects next (`on`), or out from under them.
void TemplateStore::expect(Template &tmpl, bool on)
{
    uint64_t pcs[2] = { tmpl.next_pc(), tmpl.next_pc() };

    if (!tmpl.insns.empty() && tmpl.insns.back()->undefined) {
        pcs[1] = tmpl.insns.back()->pc;
    }
    for (int i = 0; i < (pcs[0] == pcs[1] ? 1 : 2); i++) {
        if (on) {
            expecting.emplace(pcs[i], &tmpl);
            continue;
        }
        auto range = expecting.equal_range(pcs[i]);
        auto held = std::find_if(range.first, range.second,
                                 [&tmpl](const auto &pair) { return pair.second == &tmpl; });
        if (held != range.second) {
            expecting.erase(held);
        }
    }
}

// Whether the template still stands for the bytes in memory: each of its instructions is the
// most recent decode at its PC of what it is there, a slot or none.  An undefined last
// instruction of a template not yet written gives way first to a decode of the same bytes that
// has a word: the guest enabled what the instruction needs and ran it again.
// PLAN 02 §1.7: "Changed bytes under a block's start PC mint a new revision of that block"
bool TemplateStore::current(Template &tmpl, const Decoded &log) const
{
    if (tmpl.insns.back()->undefined && !tmpl.written) {
        const Insn *tail = tmpl.insns.back();
        const Insn *now = log.newest(tail->pc, tail->delay_slot);

        if (now != tail && !now->undefined && now->bytes == tail->bytes) {
            tmpl.insns.back() = now;
        }
    }
    return std::all_of(tmpl.insns.begin(), tmpl.insns.end(), [&log](const Insn *insn) {
        return log.newest(insn->pc, insn->delay_slot) == insn;
    });
}

// 03 T2.4 and T2.5: a template whose end is not in yet takes the instructions the log holds
// from the PC it expects, up to its terminator and the terminator's slot: after a branch that
// has one, the decode of the next instruction as its slot.
// PLAN 03 §T2: "the template is complete; compute `hash`; `by_terminator[terminator pc] +=
// template`"
void TemplateStore::extend(Template &tmpl, const Decoded &log)
{
    while (!tmpl.complete()) {
        const Insn *next = log.newest(tmpl.next_pc(), tmpl.insns.back()->slot_follows);

        if (next == nullptr) {
            expect(tmpl, true);
            return;
        }
        tmpl.insns.push_back(next);
    }
    tmpl.hash = hash_of(tmpl);
    if (const Insn *terminator = tmpl.terminator()) {
        by_terminator[terminator->pc].push_back(&tmpl);
    }
}

void TemplateStore::resume(uint64_t pc, const Decoded &log)
{
    std::vector<Template *> waiting;
    auto range = expecting.equal_range(pc);

    for (auto it = range.first; it != range.second; ++it) {
        waiting.push_back(it->second);
    }
    for (Template *tmpl : waiting) {
        expect(*tmpl, false);
        if (current(*tmpl, log)) {
            extend(*tmpl, log);
        } else {
            expect(*tmpl, true);
        }
    }
}

Template *TemplateStore::find_or_create(uint64_t start_pc, bool slot, const Decoded &log,
                                        Origin origin, bool system)
{
    std::vector<Template *> &revisions = by_start[start_pc];
    const Insn *first = log.newest(start_pc, slot);

    for (Template *known : revisions) {
        // Whether its end is still awaited is asked first: an undefined last instruction
        // that gives way to a terminator ends the template here.
        const bool awaited = !known->complete();

        if (known->insns.front()->delay_slot != slot) {
            continue;
        }
        if (awaited) {
            expect(*known, false);
        }
        if (current(*known, log)) {
            if (awaited) {
                extend(*known, log);
            }
            return known;
        }
        if (awaited) {
            expect(*known, true);
        }
    }

    auto made = std::make_unique<Template>();
    Template *tmpl = made.get();

    tmpl->id = origin == Origin::STATIC ? next_static_id++ : next_id++;
    tmpl->start_pc = start_pc;
    tmpl->insns.push_back(first);
    tmpl->origin = origin;
    // PLAN 03 §T2: "vaddr_is_kernel(start_pc); one value per block"
    tmpl->system = system;
    tmpl->symbol = first->symbol != nullptr ? first->symbol : "";
    by_id[tmpl->id] = std::move(made);
    revisions.insert(revisions.begin(), tmpl);
    extend(*tmpl, log);
    return tmpl;
}

namespace {
// The `after` callback for the instruction last decoded: the marker's, where it ends a whole
// START or END sequence of the translation, which is then the instructions before it by whole
// slots; plain T3.after otherwise.  Each slot must be one instruction of the slot's width, so
// bytes that decode otherwise (another mode, another length) are no marker.
// PLAN 03 §T2: "the test is a comparison of this block's byte stream against them, and nothing
// is kept across translation blocks; a match registers the matching instruction index for T7"
qemu_plugin_after_insn_cb_t marker_ending(const std::vector<const Insn *> &decoded)
{
    const Tracer &state = tracer();

    if (!marker_window(state.options)) {
        return after;
    }
    for (int which = 0; which < 2; which++) {
        const CstMarkerSeq &seq = state.markers[which];
        bool whole = decoded.size() >= seq.insns;
        for (size_t s = 0; whole && s < seq.insns; s++) {
            const std::vector<uint8_t> &bytes = decoded[decoded.size() - seq.insns + s]->bytes;
            whole = bytes.size() == seq.insn_bytes &&
                    std::equal(bytes.begin(), bytes.end(), seq.bytes + s * seq.insn_bytes);
        }
        if (whole) {
            return which == 0 ? after_start : after_end;
        }
    }
    return after;
}
} // namespace

void translate(qemu_plugin_id_t, struct qemu_plugin_tb *tb)
{
    Tracer &state = tracer();
    std::lock_guard<std::mutex> hold(state.lock);
    std::vector<const Insn *> decoded;

    for (size_t i = 0; i < qemu_plugin_tb_n_insns(tb); i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);

        // PLAN 03 §T2: "Append `f` as an `Insn` (`opcode = Vocab[f.word]`) to the template"
        const Insn *logged = state.decoded.put(decoded_insn(reg_map(),
                                                            *qemu_plugin_insn_facts(insn),
                                                            qemu_plugin_insn_symbol(insn)));

        decoded.push_back(logged);
        // The callbacks are keyed by the log's instruction, which never moves.  The block and
        // the index are the entry builder's to keep: each segment has its own template of
        // the block.
        // PLAN 03 §T2: "register `after` and memory callbacks on the instruction with `key =
        // (template.id, index)`"
        // PLAN 03 §T2: "Marker test (T7.marker): the START and END sequences arrive whole
        // inside one translation block (P7)"
        qemu_plugin_register_after_insn_cb(insn, marker_ending(decoded),
                                           const_cast<Insn *>(logged));
        qemu_plugin_register_vcpu_mem_cb(insn, mem, QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_RW,
                                         const_cast<Insn *>(logged));
    }
    place(decoded);
    // PLAN 04 §3.7: "the `vcpu_tb_exec` callback registered per translation block with `udata =
    // n_insns`"
    // It reads the registers: a thread's register file is read there, at the block's start.
    const BlockHead &head =
        *state.heads.insert(BlockHead{ qemu_plugin_tb_vaddr(tb), qemu_plugin_tb_n_insns(tb) })
             .first;

    qemu_plugin_register_vcpu_tb_exec_cb(tb, tick, QEMU_PLUGIN_CB_R_REGS,
                                         const_cast<BlockHead *>(&head));
}

// PLAN 04 §2.1: "returns the facts up to and including the first `kind != NONE` instruction
// and, on MIPS, its slot"
void decoded_at(const InsnFacts *facts, size_t n)
{
    std::vector<const Insn *> decoded;

    for (size_t i = 0; i < n; i++) {
        decoded.push_back(tracer().decoded.put(decoded_insn(reg_map(), facts[i], nullptr)));
    }
    place(decoded);
}

} // namespace champsim_tracer
