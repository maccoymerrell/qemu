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

// What the decode of an instruction stated, a word at a time and in one order.
// PLAN 02a §1: "the emulator states, from its own decode rule, the facts that do not change
// between executions"
template <typename Word> void stated(const Insn &insn, Word &&word)
{
    const auto each = [&word](const auto &list) {
        word(list.size());
        for (const auto &value : list) {
            word(value);
        }
    };
    const auto regs = [&word](const std::vector<RegRef> &list) {
        word(list.size());
        for (const RegRef &reg : list) {
            word(reg.id);
            word(reg.width);
            word(reg.extent);
        }
    };

    each(insn.bytes);
    for (uint64_t fact : { uint64_t(insn.opcode), uint64_t(insn.undefined), uint64_t(insn.atomic),
                           uint64_t(insn.kind), uint64_t(insn.flags),
                           uint64_t(insn.has_static_target), insn.static_target,
                           uint64_t(insn.delay_slot), uint64_t(insn.slot_follows),
                           uint64_t(insn.has_imm), uint64_t(insn.imm), uint64_t(insn.n_loads),
                           uint64_t(insn.n_stores), uint64_t(insn.dep.limbs),
                           uint64_t(insn.has_vec), uint64_t(insn.vec.elem_width),
                           uint64_t(insn.vec.lane_parallel) }) {
        word(fact);
    }
    regs(insn.src);
    regs(insn.dst);
    each(insn.dep.dst_dep);
    each(insn.dep.store_data_dep);
    each(insn.dep.load_addr_dep);
    each(insn.dep.store_addr_dep);
    each(insn.vec.lanes_per_operand);
    each(insn.vec.pos_operand);
}

// Whether two decodes at one PC are one instruction: the same bytes, and the same stated of
// them.  The bytes alone do not say it.  The CPU decodes them in the mode it is in, and in
// another mode the same bytes are another instruction: an operand of another size, a far jump
// that may switch tasks where tasks exist.  The emulator's callback for an execution brings
// what its own decode stated, so each decode is an instruction of its own here.
// PLAN 02 §1.7: "revision again; a record names the bytes that executed"
bool same_decode(const Insn &a, const Insn &b)
{
    std::vector<uint64_t> of_a;
    std::vector<uint64_t> of_b;

    stated(a, [&of_a](uint64_t fact) { of_a.push_back(fact); });
    stated(b, [&of_b](uint64_t fact) { of_b.push_back(fact); });
    return of_a == of_b;
}

// What a template that gave its content up is known by: of what the decodes of the block's
// instructions stated, so that a block is that template exactly where its instructions would
// have been the template's own.
// PLAN 03 §T2: "of insns' bytes; survives when insns are dropped (memory limit)"
uint64_t hash_of(const std::vector<const Insn *> &block)
{
    uint64_t hash = 0xcbf29ce484222325ull;      // FNV-1a, 64 bits, a byte at a time

    for (const Insn *insn : block) {
        stated(*insn, [&hash](uint64_t fact) {
            for (int byte = 0; byte < 8; byte++) {
                hash = (hash ^ (fact >> (8 * byte) & 0xff)) * 0x100000001b3ull;
            }
        });
    }
    return hash;
}

// The host memory one instruction of the log takes.
// PLAN 03 §T2: "if `origin == WP`, add the template's size to `wp_bytes`"
uint64_t size_of(const Insn &insn)
{
    const Dep &dep = insn.dep;
    const size_t masks = dep.dst_dep.capacity() + dep.store_data_dep.capacity() +
                         dep.load_addr_dep.capacity() + dep.store_addr_dep.capacity();

    return sizeof(Insn) + insn.bytes.capacity() +
           (insn.src.capacity() + insn.dst.capacity()) * sizeof(RegRef) +
           masks * sizeof(uint64_t) + insn.vec.lanes_per_operand.capacity() +
           insn.vec.pos_operand.capacity() * sizeof(uint16_t);
}

// The target's registers under their generic ids, made once the target's name is known.
const RegMap &reg_map()
{
    static const RegMap regs(tracer().target_name.c_str());

    return regs;
}

} // namespace

// The log holds at a PC what the correct path has there, most recent first, and behind that
// what only a session decoded.  A session's decode takes no place among the correct path's:
// the blocks the log is asked for are the correct path's (`newest`), so that neither a wrong
// path nor the freeing of what one decoded reaches a name the correct path gives.
// PLAN 02 §9.5: "turning the wrong path on, `wpdepth`, host code size and host load change
// nothing on the correct path"
const Insn *Decoded::put(Insn &&insn, bool committed)
{
    std::vector<std::unique_ptr<Insn>> &list = at[insn.pc];
    auto same = std::find_if(list.begin(), list.end(),
                             [&insn](const std::unique_ptr<Insn> &known) {
                                 return same_decode(*known, insn);
                             });

    if (same == list.end()) {
        same = list.insert(list.end(), std::make_unique<Insn>(std::move(insn)));
        insns++;
    } else if ((*same)->symbol == nullptr) {
        // the instruction may have been decoded first for a block that runs into it
        (*same)->symbol = insn.symbol;
    }
    const Insn *held = same->get();

    if (committed) {
        renew(held);
    }
    return held;
}

// Where another decode was the correct path's most recent here, a block that runs through
// this PC may run on to where nothing was decoded yet.
// PLAN 02 §1.7: "Changed bytes under a block's start PC mint a new revision of that block"
void Decoded::renew(const Insn *insn)
{
    // it is the most recent already, and no decode has taken another's place since
    if (insn->newest_at == changes) {
        return;
    }
    std::vector<std::unique_ptr<Insn>> &list = at[insn->pc];
    auto held = std::find_if(list.begin(), list.end(),
                             [insn](const std::unique_ptr<Insn> &known) {
                                 return known.get() == insn;
                             });

    if (held == list.end()) {
        return;
    }
    if (held != list.begin() && list.front()->committed) {
        changes++;
    }
    insn->committed = true;
    std::rotate(list.begin(), held, held + 1);
    insn->newest_at = changes;
}

// PLAN 02 §0: "its extent follows from its bytes, it is never minted at another length"
void Decoded::block(uint64_t start_pc, bool slot, std::vector<const Insn *> &into) const
{
    into.clear();
    for (const Insn *insn = newest(start_pc, slot); insn != nullptr; insn = behind(insn)) {
        into.push_back(insn);
        if (insn->ends_block()) {
            break;
        }
    }
}

// The correct path's decodes at a PC come to the front one at a time, and each that takes
// another's place there is counted: what was found most recent behind an instruction is so
// still while the count stands.  Where nothing was found, something may be by now.
// PLAN 03 §4: "The hot path is `T3.after`; everything else runs per block, per event or per
// excursion."
const Insn *Decoded::behind(const Insn *insn) const
{
    const uint32_t now = changes;

    if (insn->behind_at != now) {
        insn->behind = newest(insn->next_pc(), insn->slot_follows);
        insn->behind_at = insn->behind != nullptr ? now : 0;
    }
    return insn->behind;
}

const Insn *Decoded::newest(uint64_t pc, bool slot) const
{
    auto found = at.find(pc);

    if (found == at.end()) {
        return nullptr;
    }
    auto held = std::find_if(found->second.begin(), found->second.end(),
                             [slot](const std::unique_ptr<Insn> &insn) {
                                 return insn->committed && insn->delay_slot == slot;
                             });
    return held != found->second.end() ? held->get() : nullptr;
}

// PLAN 02 §8.6: "a block whose state was freed is the same template when seen again, and nothing
// on the correct path changes"
void Decoded::sweep()
{
    for (auto held = at.begin(); held != at.end();) {
        std::vector<std::unique_ptr<Insn>> &list = held->second;
        const size_t had = list.size();

        list.erase(std::remove_if(list.begin(), list.end(),
                                  [](const std::unique_ptr<Insn> &insn) {
                                      return !insn->committed && !insn->kept;
                                  }),
                   list.end());
        freed += had - list.size();
        insns -= had - list.size();
        for (const std::unique_ptr<Insn> &insn : list) {
            insn->kept = false;
        }
        held = list.empty() ? at.erase(held) : std::next(held);
    }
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

// PLAN 02 §3.1: "known only up to there, is completed under the same id when the rest is fetched"
// Whether the template is the block `block`: its instructions are the block's first ones, and
// all of them unless its own end is not decoded yet.  An undefined last instruction of a
// template not yet written gives way first to the block's instruction of the same bytes that
// has a word: the guest enabled what the instruction needs and ran it again.
// PLAN 02 §1.7: "Changed bytes under a block's start PC mint a new revision of that block"
bool TemplateStore::is_block(Template &tmpl, const std::vector<const Insn *> &block) const
{
    const size_t held = tmpl.insns.size();

    // A template handed to the encoder before its end was decoded is on the wire at the length
    // it had then, and keeps it: the block of a wrong path that a fetch which would fault cut.
    // Once the block is known further, it is longer than that template, and the whole block is
    // another template at this start PC.
    // PLAN format §6: "is a block whose continuation was never translated, which leaves what was
    // translated as a template of its own"
    if (held > block.size() || (held < block.size() && (tmpl.complete() || tmpl.written))) {
        return false;
    }
    if (tmpl.insns.back()->undefined && !tmpl.written) {
        const Insn *tail = tmpl.insns.back();
        const Insn *now = block[held - 1];

        if (now != tail && !now->undefined && now->pc == tail->pc && now->bytes == tail->bytes) {
            tmpl.insns.back() = now;
        }
    }
    return std::equal(tmpl.insns.begin(), tmpl.insns.end(), block.begin());
}

// The template has the block's instructions, and a wrong-path-minted one its size among the
// store's.
// PLAN 03 §T2: "if `origin == WP`, add the template's size to `wp_bytes`"
void TemplateStore::hold(Template &tmpl, const std::vector<const Insn *> &block)
{
    tmpl.insns.assign(block.begin(), block.end());
    if (tmpl.origin != Origin::WP) {
        return;
    }
    wp_bytes -= tmpl.bytes;
    tmpl.bytes = sizeof(Template) + tmpl.insns.capacity() * sizeof(const Insn *);
    for (const Insn *insn : tmpl.insns) {
        tmpl.bytes += size_of(*insn);
    }
    wp_bytes += tmpl.bytes;
}

// 03 T2.4 and T2.5: a template whose end was not decoded takes the rest of its block, up to its
// terminator and the terminator's slot, or as far as the block is decoded now.
// PLAN 03 §T2: "the template is complete; compute `hash`; `by_terminator[terminator pc] +=
// template`"
void TemplateStore::complete_with(Template &tmpl, const std::vector<const Insn *> &block)
{
    if (tmpl.insns.size() == block.size()) {
        return;
    }
    hold(tmpl, block);
    if (!tmpl.complete()) {
        return;
    }
    if (const Insn *terminator = tmpl.terminator()) {
        by_terminator[terminator->pc].push_back(&tmpl);
    }
}

Template *TemplateStore::find_or_create(uint64_t start_pc, const std::vector<const Insn *> &block,
                                        Origin origin, bool system)
{
    std::vector<Template *> &revisions = by_start[start_pc];

    // The side is the state's the block runs in, so the same instructions at one PC lie on
    // either side where the split depends on that state: machine-mode code that a wrong path
    // walks at another privilege.  A template made for one is not the other's, or the path
    // that came first would say what the other's block is.
    // PLAN 02 §6.3: "Turning the wrong path on, or changing `wpdepth`, changes nothing"
    // A template minted for the PC is no revision of a block that executes: the block gets the
    // template, and the id, it would have had with nothing minted.
    // PLAN 02 §9.2: "Nothing is executed: a minted template is exactly a block that never ran,
    // with no entry and no flag."
    for (Template *known : revisions) {
        if (known->origin == Origin::STATIC || known->system != system) {
            continue;
        }
        // PLAN 04 §3.3: "compare `bytes` against each revision's `insns` bytes (or `hash` when the
        // content was dropped)"
        if (known->insns.empty() && known->length == block.size() &&
            known->hash == hash_of(block)) {
            hold(*known, block);
            restored++;
        } else if (!known->insns.empty() && is_block(*known, block)) {
            complete_with(*known, block);
        } else {
            continue;
        }
        known->flying++;
        return known;
    }

    auto made = std::make_unique<Template>();
    Template *tmpl = made.get();
    const Insn *first = block.front();

    tmpl->id = origin == Origin::STATIC ? next_static_id++ : next_id++;
    tmpl->start_pc = start_pc;
    tmpl->origin = origin;
    // PLAN 03 §T2: "vaddr_is_kernel(start_pc); one value per block"
    tmpl->system = system;
    tmpl->symbol = first->symbol != nullptr ? first->symbol : "";
    by_id[tmpl->id] = std::move(made);
    revisions.insert(revisions.begin(), tmpl);
    complete_with(*tmpl, block);
    // A minted template is named by no entry.
    // PLAN 03 §T2: "drop `insns` of written WP templates (keep `start_pc`, `hash`, `id`)"
    tmpl->flying = origin == Origin::STATIC ? 0 : 1;
    return tmpl;
}

// PLAN 03 §T8: "If no template at `u` exists in `by_start` and `fetchable(u, ctx.priv)`"
bool TemplateStore::covers(uint64_t pc) const
{
    const auto found = by_start.find(pc);

    return found != by_start.end() && !found->second.empty();
}

// PLAN 03 §T8: "`decode_at(u)` to the terminator → `Template{ id = next_static_id++, origin =
// STATIC }`"
Template *TemplateStore::mint(uint64_t start_pc, std::vector<Insn> &&decoded, bool system)
{
    std::vector<const Insn *> block;

    for (Insn &insn : decoded) {
        minted.push_back(std::move(insn));
        block.push_back(&minted.back());
    }
    return find_or_create(start_pc, block, Origin::STATIC, system);
}

// PLAN 03 §T8: "STATIC templates are written at finalize; an executed template at the same
// `start_pc` is written in its place."
bool TemplateStore::shadowed(const Template &tmpl) const
{
    const std::vector<Template *> &revisions = by_start.at(tmpl.start_pc);

    return tmpl.origin == Origin::STATIC &&
           std::any_of(revisions.begin(), revisions.end(), [](const Template *revision) {
               return revision->origin != Origin::STATIC;
           });
}

// PLAN 03 §T2: "drop `insns` of written WP templates (keep `start_pc`, `hash`, `id`)"
bool TemplateStore::drop()
{
    const uint64_t before = freed;

    if (wp_limit == 0 || wp_bytes <= wp_limit) {
        return false;
    }
    for (const auto &held : by_id) {
        Template &tmpl = *held.second;

        // PLAN 03 §T2: "so dropping content afterwards loses nothing on the wire"
        if (tmpl.origin != Origin::WP || !tmpl.written || tmpl.flying != 0 ||
            tmpl.insns.empty()) {
            continue;
        }
        tmpl.hash = hash_of(tmpl.insns);
        tmpl.length = static_cast<uint32_t>(tmpl.insns.size());
        std::vector<const Insn *>().swap(tmpl.insns);
        wp_bytes -= tmpl.bytes;
        tmpl.bytes = 0;
        freed++;
    }
    return freed != before;
}

void TemplateStore::keep() const
{
    for (const auto &held : by_id) {
        for (const Insn *insn : held.second->insns) {
            insn->kept = true;
        }
    }
}

thread_local bool session_translates = false;

// PLAN 02 §10: "a host-memory backstop for executable data pages (MIPS kseg0, NX off); it must
// change nothing on the wire"
void reclaim(qemu_plugin_id_t)
{
    Tracer &state = tracer();
    std::lock_guard<std::mutex> hold(state.lock);
    bool dropped = false;

    for (const auto *segments : { &state.segments, &state.awaited }) {
        for (const std::unique_ptr<Segment> &segment : *segments) {
            dropped |= segment->store.drop();
        }
    }
    if (!dropped) {
        return;
    }
    // What a template of any segment still has is kept, a block's that another shares too;
    // the rest of what only sessions decoded goes.
    for (const auto *segments : { &state.segments, &state.awaited }) {
        for (const std::unique_ptr<Segment> &segment : *segments) {
            segment->store.keep();
        }
    }
    state.decoded.sweep();
}

namespace {
// The emulator's callback before an instruction that writes the stack pointer otherwise than
// by arithmetic on it, or returns from an exception, in system mode: T4 reads the register as
// it stands, which the instruction's delivery cannot give any more.
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
void stack_ahead(unsigned int vcpu, void *)
{
    sp_ahead(vcpu);
}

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

// Whether `symbol`, QEMU's at a translation's first instruction, is the one a `symbol` window
// names: a block inside the function has it as its start has.
// PLAN 03 §T7: "The `symbol` window counts block entries whose template's `symbol` is the named
// one and opens at the Nth."
bool seeks(const char *symbol)
{
    const std::optional<Window> &window = tracer().options.window;

    return window && window->mode == WindowMode::SYMBOL && symbol != nullptr &&
           window->keys.at("name") == symbol;
}

// `count` at the entry of the translation block `head` is of.  A user-mode run under a window
// counts the block in the translated code, and calls `count` where the vCPU's slot is on, where
// the block's entry takes its thread's position to the one a window is next decided at
// (Tracer.ahead, whose test is unsigned; the position behind the block a cut one belongs to is
// `whole - insns` further on), and at every entry of a block of the symbol a `symbol` window
// names.  Every other run calls it where the vCPU's slot is on.
// PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
// next boundary, in user mode; system mode keeps the plain callback"
// PLAN 03 §T7: "The `symbol` window counts block entries whose template's `symbol` is the named
// one and opens at the Nth."
void count_callbacks(struct qemu_plugin_tb *tb, const BlockHead &head)
{
    Tracer &state = tracer();
    void *udata = const_cast<BlockHead *>(&head);
    const bool ahead = !state.system && state.options.window.has_value();

    if (ahead) {
        qemu_plugin_register_vcpu_tb_exec_inline_per_vcpu(tb, QEMU_PLUGIN_INLINE_ADD_U64,
                                                          state.ahead, head.insns);
    }
    if (ahead && head.named) {
        qemu_plugin_register_vcpu_tb_exec_cb(tb, count, QEMU_PLUGIN_CB_R_REGS, udata);
        return;
    }
    qemu_plugin_register_vcpu_tb_exec_cond_cb(tb, count, QEMU_PLUGIN_CB_R_REGS,
                                              QEMU_PLUGIN_COND_NE, state.counting, 0, udata);
    if (ahead) {
        qemu_plugin_register_vcpu_tb_exec_cond_cb(tb, count, QEMU_PLUGIN_CB_R_REGS,
                                                  QEMU_PLUGIN_COND_GE, state.ahead,
                                                  REACHED - (head.whole - head.insns), udata);
    }
}

// The callbacks at a translation block's entry, and what they are told of the block; `symbol`
// is QEMU's at its first instruction.  They read the registers: a thread's register file is read
// there, at the block's start.  The caller holds the Tracer's lock.
// PLAN 04 §3.7: "the `vcpu_tb_exec` callback registered per translation block with `udata =
// n_insns`"
void entry_callbacks(struct qemu_plugin_tb *tb, const char *symbol)
{
    Tracer &state = tracer();
    BlockHead made{ qemu_plugin_tb_vaddr(tb), qemu_plugin_tb_n_insns(tb), seeks(symbol) };

    // PLAN 02 §9.5: "turning the wrong path on, `wpdepth`, host code size and host load change
    // nothing on the correct path"
    made.whole = qemu_plugin_tb_n_insns_uncut(tb);
    const BlockHead &head = *state.heads.insert(made).first;

    // `tick` runs where the vCPU's instructions are delivered or an event waits to be drained,
    // and the emulator makes no call for it on a vCPU that has neither.  `count` runs behind it
    // on a vCPU whose slot is on, whatever is delivered to it: the position counts every block
    // of the threads it is kept for.
    // PLAN 04 §3.7: "an inline add on a per-vCPU scoreboard plus a conditional callback at the
    // next boundary"
    // PLAN 02 §8.2: "The position counts correct-path instructions exactly as the BBV plugin
    // counts them"
    qemu_plugin_register_vcpu_tb_exec_owed_cb(tb, tick, QEMU_PLUGIN_CB_R_REGS,
                                              const_cast<BlockHead *>(&head));
    count_callbacks(tb, head);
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
                                                            qemu_plugin_insn_symbol(insn)),
                                               !session_translates);

        decoded.push_back(logged);
        // The callbacks are keyed by the log's instruction, which never moves.  The block and
        // the index are the entry builder's to keep: each segment has its own template of
        // the block.
        // PLAN 03 §T2: "register `after` and memory callbacks on the instruction with `key =
        // (template.id, index)`"
        // PLAN 03 §T2: "Marker test (T7.marker): the START and END sequences arrive whole
        // inside one translation block (P7)"
        const qemu_plugin_after_insn_cb_t ending = marker_ending(decoded);

        qemu_plugin_register_after_insn_cb(insn, ending, const_cast<Insn *>(logged));
        // The instruction that ends a marker is delivered wherever it runs.  In the kernel of a
        // context that is not traced T4 is told the writes of the stack pointer that are not
        // arithmetic on it, where the kernel goes from one thread's work to another's
        // (`moved`), and the calls and returns, where it begins a thread (`went`).  The stack
        // pointer is read ahead of an instruction that writes it otherwise than by arithmetic
        // on it or returns from an exception, by the emulator's own callback before the
        // instruction (`sp_ahead`): T4 judges the write by both its ends.
        // PLAN 03 §T4: "an ungated context's `after` callbacks apply events and return."
        // PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of
        // one address space enter or leave the kernel at the same stack pointer"
        const bool ahead = logged->sp_write >= SpWrite::FRAME || logged->kind == KIND_ERET;
        const bool watched = state.system && (logged->sp_write >= SpWrite::FRAME ||
                                              (logged->flags & (FLAG_CALL | FLAG_RETURN)) != 0);

        qemu_plugin_after_insn_mark(insn, ending != after ? QEMU_PLUGIN_AFTER_ALWAYS
                                          : watched       ? QEMU_PLUGIN_AFTER_WATCH
                                                          : QEMU_PLUGIN_AFTER_UNMARKED);
        if (state.system && ahead) {
            qemu_plugin_register_vcpu_insn_exec_cb(insn, stack_ahead, QEMU_PLUGIN_CB_R_REGS,
                                                   nullptr);
        }
        qemu_plugin_register_vcpu_mem_cb(insn, mem, QEMU_PLUGIN_CB_NO_REGS, QEMU_PLUGIN_MEM_RW,
                                         const_cast<Insn *>(logged));
    }
    entry_callbacks(tb, decoded.front()->symbol);
}

// PLAN 04 §2.1: "returns the facts up to and including the first `kind != NONE` instruction
// and, on MIPS, its slot"
void decoded_at(const InsnFacts *facts, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        tracer().decoded.put(decoded_insn(reg_map(), facts[i], nullptr), true);
    }
}

// PLAN 03 §T2: "Append `f` as an `Insn` (`opcode = Vocab[f.word]`) to the template"
Insn minted_insn(const InsnFacts &facts)
{
    return decoded_insn(reg_map(), facts, nullptr);
}

namespace {
// One more visit of `target` among `targets`, a target seen for the first time after the others.
// PLAN 04 §3.3: "insertion order kept: `targets` is a small vector of `(pc, count)`"
void visit(Targets &targets, uint64_t target, uint64_t count)
{
    auto seen = std::find_if(targets.begin(), targets.end(),
                             [target](const auto &known) { return known.first == target; });

    if (seen != targets.end()) {
        seen->second += count;
    } else {
        targets.emplace_back(target, count);
    }
}
} // namespace

// PLAN 03 §T5: "At every correct-path terminator seal, on the entry's template: `runs++`;
// `targets[outcome.target]++` (a not-taken branch went to its fall-through)."
// The caller holds the Tracer's lock; the entry has its template and its outcome.
void history_update(const Entry &entry)
{
    static uint64_t sightings;
    Template &tmpl = *entry.tmpl;

    tmpl.runs++;
    visit(tmpl.targets, entry.outcome->target, 1);
    if (tmpl.met.size() < tmpl.targets.size()) {
        tmpl.met.push_back(sightings++);
    }
}

// PLAN 03 §T2: "It is per branch instruction, so where several templates end at one terminator
// (overlapping blocks) the history is the sum over `by_terminator[pc]`."
// Each segment has a history of its own, and the one summed is `store`'s.
// PLAN 03 §T7: "overlapping regions are open at once, each receiving every entry and excursion
// independently (their histories differ, so their wrong paths may differ: each gets its own)"
// The caller holds the Tracer's lock.  The targets stand in the order the branch was first seen
// to go to them, whichever of the templates that end at it ran then.
// PLAN 02 §6.2: "the target this branch PC has gone to most often on the correct path other than
// *t*; a tie goes to the earliest observed"
Targets history_sum(const TemplateStore &store, uint64_t pc)
{
    struct Seen {
        uint64_t met, pc, count;
    };
    auto ending = store.by_terminator.find(pc);
    std::vector<Seen> seen;
    Targets sum;

    if (ending == store.by_terminator.end()) {
        return sum;
    }
    if (ending->second.size() == 1) {
        return ending->second.front()->targets;
    }
    for (const Template *tmpl : ending->second) {
        for (size_t k = 0; k < tmpl->targets.size(); k++) {
            const uint64_t target = tmpl->targets[k].first;
            auto same = std::find_if(seen.begin(), seen.end(),
                                     [target](const Seen &known) { return known.pc == target; });

            if (same == seen.end()) {
                seen.push_back({ tmpl->met[k], target, tmpl->targets[k].second });
            } else {
                same->met = std::min(same->met, tmpl->met[k]);
                same->count += tmpl->targets[k].second;
            }
        }
    }
    std::sort(seen.begin(), seen.end(),
              [](const Seen &one, const Seen &other) { return one.met < other.met; });
    for (const Seen &known : seen) {
        sum.emplace_back(known.pc, known.count);
    }
    return sum;
}

} // namespace champsim_tracer
