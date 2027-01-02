/*
 * PLAN 04 §1.1: "`Insn`, `Template`, `TemplateStore`, `VcpuDecode`, `translate`, the history
 * update"
 *
 * ChampSim Tracer, parts T2 and T5: the template builder, the template store, the branch history
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// A template is the static content of one true basic block: the instructions from a block start
// to its terminator (the first instruction whose kind is not KIND_NONE) and, where the
// terminator has one, its delay slot.  A block is keyed by its start PC and never changes; a
// translation block of the emulator is not a block, and one block may be decoded across several
// of them.
//
// What a translation gives is the decoded facts of its instructions, and those belong to no
// segment: the emulator translates code once and runs it under every segment that is open
// then or opens later.  The run keeps them in one log (`Decoded`), and a segment's store builds
// a block's template from the log where execution first starts the block, and completes one
// whose rest was not yet decoded when that rest is translated.
//
// T5's two functions are declared here and written by part T5.

#ifndef CHAMPSIM_TRACER_TEMPLATE_H
#define CHAMPSIM_TRACER_TEMPLATE_H

#include <atomic>
#include <deque>
#include <memory>
#include <string>
#include <unordered_map>
// PLAN 02 §9.2: "Only bytes a fetch could reach are decoded (§6.4); an address that would fault
// is skipped and counted."
#include <unordered_set>
#include <utility>
#include <vector>

#include "champsim_tracer_common.h"
#include "champsim_tracer_vocab.h"

namespace champsim_tracer {

struct Entry;       // T3, champsim_tracer_entry.h
struct Template;

// The dependency map of one instruction, copied out of the InsnFacts that stated it (the
// instrument's arrays live only for the translation callback).
// PLAN 03 §T2: "the dependency map and its positions, as P1 delivers them"
// PLAN 03 §P1: "bits index src[], then load positions, then imm"
struct Dep {
    uint8_t limbs = 0;                      // every mask is `limbs` 64-bit limbs, LS limb first
    std::vector<uint64_t> dst_dep;          // one mask per destination
    std::vector<uint64_t> store_data_dep;   // one mask per store position
    std::vector<uint64_t> load_addr_dep;    // one mask per load position
    std::vector<uint64_t> store_addr_dep;   // one mask per store position
};

// The lane geometry of a vector instruction (03 T2 `vec`, as P1 delivers it).  The operands are
// the sources, the destinations, and after them the registers stated once more as memory
// fills them.
// PLAN 03 §P1: "pos_operand[]: load/store position → operand index"
struct Vec {
    uint8_t elem_width = 0;
    bool lane_parallel = false;
    std::vector<uint8_t> lanes_per_operand;
    std::vector<uint16_t> pos_operand;
};

// A count read without the Tracer's lock and written under it.
struct Count : std::atomic<uint32_t> {
    Count(uint32_t n = 0) : std::atomic<uint32_t>(n) {}
    Count(const Count &from) : std::atomic<uint32_t>(from.load()) {}
    using std::atomic<uint32_t>::operator=;
};

// What the value an instruction writes to the stack pointer is made of, as its dependency map
// states it, in the order of how far it can take the stack pointer:
//  ALONG    the stack pointer itself: a push, a pop, a frame made or dropped move it along one
//           stack;
//  FRAME    the frame pointer: a frame unwound by its frame pointer stays on its stack;
//  STACKED  memory the stack pointer itself addresses: a value the stack held, taken up from
//           the frame the stack pointer stood at;
//  LOAD     none of these: a load can put the stack pointer on another stack.
// PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
// address space enter or leave the kernel at the same stack pointer"
// PLAN 03 §P1: "bits index src[], then load positions, then imm"
enum class SpWrite : uint8_t { NONE, ALONG, FRAME, STACKED, LOAD };

// One decoded instruction (03 T2 `Insn`): what the emulator's decode rule states of the bytes
// at one PC.  It is made once, when it is first decoded, and never moves; templates point at
// it.  What it states never changes: the two fields at its end are the log's.
struct Insn {
    uint64_t pc = 0;
    std::vector<uint8_t> bytes;
    GenericOpcode opcode = GEN_OP_UNKNOWN;  // from T1
    // PLAN 02 §1.6: "The instruction is classified as illegal, with its length, in its block's
    // template."
    bool undefined = false;
    bool atomic = false;                    // its word carries the atomic flag (T1)
    Kind kind = KIND_NONE;
    uint8_t flags = 0;                      // Flags bits
    bool has_static_target = false;
    uint64_t static_target = 0;
    bool delay_slot = false;
    bool slot_follows = false;              // a terminator whose delay slot comes after it
    std::vector<RegRef> src;
    std::vector<RegRef> dst;
    bool has_imm = false;
    int64_t imm = 0;
    uint16_t n_loads = 0;
    uint16_t n_stores = 0;
    Dep dep;
    bool has_vec = false;
    Vec vec;
    // Where it writes the stack pointer: that register's place among `dst`, or -1, and what
    // the value written is made of (`SpWrite`).
    // PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
    // address space enter or leave the kernel at the same stack pointer"
    int16_t sp_dst = -1;
    SpWrite sp_write = SpWrite::NONE;
    // QEMU's symbol at pc; the string lives for the run.  Only a translation brings it.
    const char *symbol = nullptr;
    // Decoded::changes when an entry last opened at this instruction with the log holding the
    // block of the context that ran it: no decode has taken another's place since.
    mutable Count whole_at;
    // What the log last found of this one, each with Decoded::changes then: the correct path's
    // most recent decode behind it in its block, and that it is itself the most recent at its
    // PC.  Both stand while no decode has taken another's place since.  The log's, read and
    // written as the log is.
    // PLAN 03 §4: "The hot path is `T3.after`; everything else runs per block, per event or per
    // excursion."
    mutable const Insn *behind = nullptr;
    mutable uint32_t behind_at = 0;
    mutable uint32_t newest_at = 0;
    // Whether the correct path has it: a translation outside a session made it, the correct
    // path decoded it for a block of its own, or it executed there.  Such an instruction is
    // the program's code and is never freed: the emulator's pending callback, a vCPU's open
    // block and a cut hold it by address across a flush of the translations.  `kept`
    // stands, during a reclaim, on one a template still has.
    // PLAN 02 §8.6: "The memory limit on wrong-path-minted templates frees their state rather
    // than letting it grow"
    mutable bool committed = false;
    mutable bool kept = false;

    uint64_t next_pc() const { return pc + bytes.size(); }
    // PLAN 03 §T2: "If `f.kind != NONE` and no delay slot follows it (MIPS branches and jumps
    // have one; traps, syscalls and exception returns do not), or `f.delay_slot`: the template
    // is complete"
    bool ends_block() const { return delay_slot || (kind != KIND_NONE && !slot_follows); }
};

// Every decode of the run, by PC.  The list at a PC holds one instruction per distinct decode
// of the bytes there: the correct path's, the most recent first, and behind them what only a
// session decoded, which the log's blocks never hold.
// PLAN 02 §1.7: "bytes that return to an earlier form are that earlier revision again"
//
// The log is one for every address space, and two programs may have other code at one address:
// the most recent decode at a PC is the last context's that decoded there, not the code of
// whichever context runs.  So the log is asked for a block only where an entry opens, by the
// context that runs the block, once what that context executes is the most recent again
// (`renew`, and a decode through the live context where the log has moved): what it answers
// then names the block for that execution (T3 `VcpuBuild::block`).
//
// The bytes at one PC can be a branch's delay slot and, reached by a jump, the first
// instruction of a block.  Those are two decodes, each the most recent of its own kind: the
// slot ends its branch's block, and the other runs on to a terminator of its own.
// PLAN 03 §P1: "the slot instruction is the one with `delay_slot`"
//
// The same bytes at one PC are two decodes as well where the CPU ran them in two modes, and
// the decode rule states other registers or positions of them in each.
struct Decoded {
    // Each instruction is held singly: one never moves once it is in, and one can be freed.
    std::unordered_map<uint64_t, std::vector<std::unique_ptr<Insn>>> at;
    Count changes = 1;                      // how often a decode took another's place at its PC
    uint64_t insns = 0;                     // the instructions held
    uint64_t freed = 0;                     // the instructions sweeps freed, over the run

    // The log's instruction for this decode: the one already held where the bytes at its PC
    // decoded to the same before, a new one otherwise.  Where `committed` it is the correct
    // path's from here on and the most recent of the correct path's at its PC (`renew`); a
    // session's decode is the most recent of nothing.
    const Insn *put(Insn &&insn, bool committed);
    // Free what only sessions decoded and no template still has (`kept`).  What the correct
    // path has stays as it is, so the log answers the same before and after.
    // PLAN 02 §8.6: "a block whose state was freed is the same template when seen again, and
    // nothing on the correct path changes"
    void sweep();
    // `insn` executes on the correct path: the bytes at its PC are its own, and it is the
    // correct path's most recent decode there.
    // PLAN 02 §1.7: "revision again; a record names the bytes that executed"
    void renew(const Insn *insn);
    // The correct path's most recent decode at `pc` as a delay slot (`slot`) or as none; null
    // where it has none.
    const Insn *newest(uint64_t pc, bool slot) const;
    // The block that starts at `start_pc`, its first instruction a delay slot or not as `slot`
    // says: the most recent decodes in order, to the one that ends the block, or as far as
    // anything was decoded.  Empty where nothing was decoded at `start_pc`.
    // PLAN 02 §0: "its extent follows from its bytes, it is never minted at another length"
    void block(uint64_t start_pc, bool slot, std::vector<const Insn *> &into) const;
    // The correct path's most recent decode where a block goes on behind `insn`; null where it
    // has none.
    const Insn *behind(const Insn *insn) const;
};

enum class Origin : uint8_t { CP, WP, STATIC };

// One target a terminator went to and how often.
// PLAN 04 §3.3: "insertion order kept: `targets` is a small vector of `(pc, count)`"
using Targets = std::vector<std::pair<uint64_t, uint64_t>>;

// The static content of one block (03 T2 `Template`), with the branch history of its terminator.
struct Template {
    uint32_t id = 0;
    uint64_t start_pc = 0;
    std::vector<const Insn *> insns;        // the log's instructions, in address order

    // PLAN 03 §T2: "vaddr_is_kernel(start_pc); one value per block"
    bool system = false;
    std::string symbol;                     // QEMU's symbol at start_pc; empty when it has none

    uint64_t runs = 0;                      // correct-path executions of the terminator
    // PLAN 03 §T2: "where the terminator went on the correct path, in first-seen order"
    Targets targets;
    // When each of `targets` was first seen, by the tracer's count of first sightings: what puts
    // in one order the targets of the several templates that end at one branch.
    // PLAN 02 §6.2: "the target this branch PC has gone to most often on the correct path other
    // than *t*; a tie goes to the earliest observed"
    std::vector<uint64_t> met;
    // Of what the decodes of its instructions stated, their bytes among it (the bytes alone do
    // not say which instruction a decode is): made where the template gives its content up,
    // and with `length`, the number of its instructions then, what its block is known by until
    // the content is back.
    // PLAN 03 §T2: "of insns' bytes; survives when insns are dropped (memory limit)"
    uint64_t hash = 0;
    uint32_t length = 0;
    uint64_t bytes = 0;                     // what it adds to the store's `wp_bytes`
    // The entries that name it and are not written yet: its content is theirs to read.
    uint32_t flying = 0;
    Origin origin = Origin::CP;
    bool written = false;                   // handed to the encoder (T9)

    // The number of its instructions, whether it holds their content or gave it up.
    size_t size() const { return insns.empty() ? length : insns.size(); }

    // PLAN 03 §T2: "complete when the last insn's kind != NONE (and its slot, if any, is in)"
    bool complete() const;
    // The PC after the terminator, after its delay slot where there is one.
    uint64_t fall_through_pc() const;
    // PLAN 03 §1: "A block runs from its start to and including the first instruction with
    // `kind != NONE` (its **terminator**) and, on MIPS, that terminator's delay slot."
    // Null while no instruction with a kind is decoded.  A delay slot can have a kind of its
    // own (a conditional trap): the block's terminator, and its outcome's place, is the branch.
    const Insn *terminator() const;
    // The PC after the last instruction decoded so far.
    uint64_t next_pc() const;
};

// The first id of a template for code that never executed: the upper half of the id space.
// PLAN 02 §9.2: "Its id comes from above the executed blocks', so the body is byte-identical
// with the option on or off"
constexpr uint32_t STATIC_ID_BASE = 0x80000000u;

// The templates of one segment (03 T2 `TemplateStore`).  A store carries nothing from another
// segment's, so a SimPoint region's dictionary and history are its own.
// PLAN 02 §8.3: "carrying nothing from a prior region, no branch history, no dictionary state,
// no counts"
struct TemplateStore {
    // Revisions at one start PC, most recent first: changed bytes mint a new revision, bytes
    // that return to an earlier form select that revision again (02 §1.7).
    std::unordered_map<uint64_t, std::vector<Template *>> by_start;
    std::unordered_map<uint32_t, std::unique_ptr<Template>> by_id;    // owns every template
    // PLAN 03 §T2: "every template ending at this branch (overlapping blocks share one)"
    std::unordered_map<uint64_t, std::vector<Template *>> by_terminator;

    uint32_t next_id = 1;                   // executed templates: 1, 2, 3, ...
    // PLAN 03 §T2: "STATIC templates: from a high base, written at close (02 §9.2)"
    uint32_t next_static_id = STATIC_ID_BASE;
    // PLAN 03 §T2: "if `origin == WP`, add the template's size to `wp_bytes`"
    uint64_t wp_bytes = 0;                  // size of the wrong-path-minted templates held
    uint64_t wp_limit = 0;                  // the memory limit on them (02 §8.6); 0: none
    uint64_t freed = 0;                     // templates that gave their content up
    uint64_t restored = 0;                  // those of them a block was seen again as
    // The instructions of the blocks that never executed.  A decode made for one enters no log
    // of the run's, so what the run decodes, and what it records, is the same with or without.
    // PLAN 02 §9.2: "Its id comes from above the executed blocks', so the body is byte-identical
    // with the option on or off, and one template exists per start PC."
    std::deque<Insn> minted;
    // The PCs a block was decoded at for minting and did not end at any byte a fetch reaches:
    // the decode is made once in the segment.
    // PLAN 02 §9.2: "Only bytes a fetch could reach are decoded (§6.4); an address that would
    // fault is skipped and counted."
    std::unordered_set<uint64_t> unended;

    // 03 T2.2: the revision at start_pc that is the block `block`, the instructions an
    // execution's context has from start_pc on (Decoded::block); a new template with the next
    // id when none is.  A revision is the block where its instructions are the block's: all of
    // them, or, while its end is not decoded, the block's first ones, and it then takes the
    // rest.  An undefined last instruction of a revision not yet written is the block's
    // instruction of the same bytes that has a word: the guest enabled what it needs and ran
    // it again.  A template lies on the side of the kernel/user split `system` names: the
    // block's, judged by the caller in the state the block runs in, and a revision is the
    // block only where it lies on that side.
    // PLAN 03 §T2: "a revision whose bytes match the bytes at `f.pc` exists and is complete,
    // select it"
    // PLAN 02 §3.1: "completed under the same id when the rest is fetched"
    // A revision that gave its content up is the block where it had as many instructions and
    // their decodes stated the same (`hash`): it takes the block's instructions back, under
    // its id.  The caller's entry names the template from here until it is written (`flying`).
    // PLAN 04 §3.3: "compare `bytes` against each revision's `insns` bytes (or `hash` when the
    // content was dropped)"
    // PLAN 03 §T2: "`by_terminator[terminator pc] += template`; `system`, `symbol` from P4"
    Template *find_or_create(uint64_t start_pc, const std::vector<const Insn *> &block,
                             Origin origin, bool system);

    // Whether a template starts at `pc`: an executed block's, or one minted there.
    // PLAN 03 §T8: "If no template at `u` exists in `by_start` and `fetchable(u, ctx.priv)`"
    bool covers(uint64_t pc) const;
    // The block `decoded`, which starts at `start_pc`, never executed, and no template covers
    // it: its instructions are the store's from here, and its template takes the next id above
    // the executed blocks'.  No execution selects that template: a block that executes at its
    // PC later has a template of its own, with the id it would have had without this one.
    // PLAN 03 §T8: "`decode_at(u)` to the terminator → `Template{ id = next_static_id++, origin =
    // STATIC }`"
    Template *mint(uint64_t start_pc, std::vector<Insn> &&decoded, bool system);
    // Whether `tmpl` was minted for a PC a block has executed at since: the executed block's
    // template is the one at that PC, and the minted one is not written.
    // PLAN 03 §T8: "STATIC templates are written at finalize; an executed template at the same
    // `start_pc` is written in its place."
    bool shadowed(const Template &tmpl) const;
    // 03 T2.7, at a flush of the emulator's translations, the one moment no translated code
    // holds an instruction: where the wrong-path-minted templates are past the limit, each of
    // them that is on the wire, and that no entry still to be written names, gives its content
    // up.  It keeps what names it (find_or_create) and what the trailer sums.  Whether any
    // did.
    // PLAN 03 §T2: "drop `insns` of written WP templates (keep `start_pc`, `hash`, `id`)"
    // PLAN 03 §6: "the memory limit drops written WP template content; no TB flush"
    bool drop();
    // Every instruction of a template that holds its content is `kept`.
    void keep() const;

private:
    bool is_block(Template &tmpl, const std::vector<const Insn *> &block) const;
    void hold(Template &tmpl, const std::vector<const Insn *> &block);
    void complete_with(Template &tmpl, const std::vector<const Insn *> &block);
};

// PLAN 04 §3.3: "the translation callback, 03 T2.1–T2.7 step for step"
//
// Every instruction of the translation goes into the run's log.  No template is made or
// extended at a translation: where a block begins, and which context's code it is, is known
// only from execution, and T3 names the block where an entry of it opens and makes the
// template where the entry is sealed (TemplateStore::find_or_create).
void translate(qemu_plugin_id_t id, struct qemu_plugin_tb *tb);

// The facts of a decode the tracer asked for itself go where a translation's do: into the
// run's log.  Nothing executed, so no callback is registered.  The caller holds the Tracer's
// lock.
// PLAN 04 §2.1: "runs the same translator in decode-only mode (`CF_NO_GOTO_TB`, no code
// generation retained, no execution)"
void decoded_at(const InsnFacts *facts, size_t n);

// Whether the translation this thread makes is a session's: set by T6 around the session's
// execution, the only place a session translates.  An instruction any other translation
// decodes is the correct path's (Insn::committed).
// PLAN 03 §T6: "templates first seen here are created with `origin = WP`"
extern thread_local bool session_translates;

// The emulator flushed its translations: 03 T2.7 in every segment that takes entries, then the
// log's sweep.  No flush is asked for.  The emulator makes its own where its code buffer is
// full, so what was decoded since the last one is no more than that buffer held; and with
// nothing asked of the emulator the limit changes nothing the guest executes.
// PLAN 02 §10: "a host-memory backstop for executable data pages (MIPS kseg0, NX off); it must
// change nothing on the wire"
void reclaim(qemu_plugin_id_t id);

// One instruction of a decode made for a block that never executed, as the plugin keeps it.  It
// enters no log: the caller gives the whole block to a store (TemplateStore::mint).
// PLAN 03 §T2: "Append `f` as an `Insn` (`opcode = Vocab[f.word]`) to the template"
Insn minted_insn(const InsnFacts &facts);

// T5, at a correct-path terminator seal: one more run of the entry's template, one more visit of
// the target its outcome names.
// PLAN 03 §T5: "Nothing is recorded on the wrong path: the history is correct-path only (02
// §6.2)"
void history_update(const Entry &entry);

// The history of one branch instruction in one segment's store, H of 03 T6.
// PLAN 04 §3.3: "the sum of `targets` over `by_terminator[pc]`"
Targets history_sum(const TemplateStore &store, uint64_t pc);

} // namespace champsim_tracer

#endif // CHAMPSIM_TRACER_TEMPLATE_H
