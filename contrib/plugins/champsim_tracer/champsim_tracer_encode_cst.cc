/*
 * PLAN 04 §1.1: "`champsim_tracer_encode_cst.{h,cc}` | T9 backend 1 | the `.cst` encoder: field
 * deltas, tags, maps, header, templates, mappings member, profile sums, IFRAME"
 *
 * ChampSim Tracer, part T9: encoder backend 1, the .cst format
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// This file writes the wire of docs/format.rst with its planned changes (f) to (k).  It holds
// the wire's vocabulary, as enums whose names are the names a trace carries in its encoding
// maps, and the two paths of the dictionary: a template goes into the templates member when it
// is handed over, and the header member, with the maps and the templates trailer, is written at
// finish.
// PLAN 04 §3.10: "three members, body (`body.cst[.codec]`) streamed from the first entry,
// templates (`templates.cst[.codec]`, planned change (f)) streamed as templates are first
// referenced, header (`header.cst[.codec]`) written at `finish` with the encoding maps, the
// header fields and the templates-section trailer (counts)"
//
// The body's records and the mappings member are the entry path's.

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iterator>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "champsim_tracer_encode_cst.h"
#include "champsim_tracer_window.h"

namespace champsim_tracer {

namespace {

// ---- the wire's vocabulary ----

// PLAN format §2: "``CST_MAGIC`` and ``CST_FID_SLOT_COUNT`` are the only numerically-fixed
// constants in the format"
const uint32_t CST_MAGIC = 0x1E545343;

// The ISA byte has no map: reference.rst "ISA identifiers" fixes its numbers.
// PLAN format §Step2: "isa : u8 ; TraceISA enum (see Reference §2)"
enum TraceISA : uint8_t {
    TRACE_ISA_UNKNOWN, TRACE_ISA_X86, TRACE_ISA_AARCH64, TRACE_ISA_RISCV, TRACE_ISA_MIPS,
};

// Every number below is this writer's own choice, and a reader learns it from the maps.
// PLAN 04 §3.10: "emitted from the plugin's own enums; `insn_flag` gains `CALL`, `RETURN` (g);
// `body_tag` carries `SPACE_SWITCH` (k); `branch_type` carries `ERET` (g)"

// PLAN format §g: "``branch_type`` takes the values ``BRANCH_NONE``, ``BRANCH_DIRECT``,
// ``BRANCH_INDIRECT``, ``BRANCH_SYSCALL``, ``BRANCH_ERET`` (exception return, new) and
// ``BRANCH_REP``"
enum BranchType : uint8_t {
    BRANCH_NONE, BRANCH_DIRECT, BRANCH_INDIRECT, BRANCH_SYSCALL, BRANCH_ERET, BRANCH_REP,
};

enum HeaderFlag : uint8_t {
    CST_FLAG_MEM_DATA = 1 << 0,
    CST_FLAG_REG_DATA = 1 << 1,
    CST_FLAG_PROFILE = 1 << 2,
    CST_FLAG_WP = 1 << 3,
    CST_FLAG_FAULT = 1 << 4,
    CST_FLAG_PHYSADDR = 1 << 5,
};

// Nine flags, so the field is two bytes on the wire, least significant first.
// PLAN format §g: "``CST_INSN_FLAG_CALL`` takes the reserved bit 3 and ``CST_INSN_FLAG_RETURN``
// bit 7, both resolved through the ``insn_flag`` map"
enum InsnFlag : uint16_t {
    CST_INSN_FLAG_BRANCH_COND = 1 << 0,
    CST_INSN_FLAG_HAS_IMM = 1 << 1,
    CST_INSN_FLAG_ATOMIC = 1 << 2,
    CST_INSN_FLAG_CALL = 1 << 3,
    CST_INSN_FLAG_VEC = 1 << 4,
    CST_INSN_FLAG_LANE_PARALLEL = 1 << 5,
    CST_INSN_FLAG_HAS_DEP_BLOCK = 1 << 6,
    CST_INSN_FLAG_RETURN = 1 << 7,
    CST_INSN_FLAG_SYSTEM = 1 << 8,
};

enum DepBlockFlag : uint8_t {
    CST_DEP_BLOCK_HAS_REG = 1 << 0,
    CST_DEP_BLOCK_HAS_ADDR = 1 << 1,
};

// PLAN format §2: "``BODY_TAG_END = 0``, ``BODY_TAG_ENTRY = 1``, ``BODY_TAG_THREAD_SWITCH = 2``,
// ``BODY_TAG_IFRAME = 3``, ``BODY_TAG_REGFILE = 4``"
// PLAN format §k: "``BODY_TAG_ASID_SWITCH`` is renamed ``BODY_TAG_SPACE_SWITCH`` (tag 5, same
// layout)"
enum BodyTag : uint8_t {
    BODY_TAG_END,
    BODY_TAG_ENTRY,
    BODY_TAG_THREAD_SWITCH,
    BODY_TAG_IFRAME,
    BODY_TAG_REGFILE,
    BODY_TAG_SPACE_SWITCH,
    BODY_TAG_DEVIO_START,
    BODY_TAG_DEVIO_STOP,
};

enum BbFlag : uint8_t {
    CST_BB_FLAG_SYNTHETIC_FAULT = 1 << 0,
    CST_BB_FLAG_TRANSLATION_UNAVAIL = 1 << 1,
    CST_BB_FLAG_WP_FIRST_TARGET_UNAVAIL = 1 << 2,
    CST_BB_FLAG_THREAD_END = 1 << 3,
    CST_BB_FLAG_BRANCH_UNRESOLVED = 1 << 4,
};

enum MetaFlag : uint8_t {
    CST_METAFLAGS_Z = 1 << 0,
    CST_METAFLAGS_N = 1 << 1,
    CST_METAFLAGS_C = 1 << 2,
    CST_METAFLAGS_V = 1 << 3,
    CST_METAFLAGS_P = 1 << 4,
};

enum AccessPattern : uint8_t { CST_PAT_NONE, CST_PAT_REGULAR, CST_PAT_IRREGULAR, CST_PAT_RANDOM };

enum ProfileFlag : uint8_t {
    CST_PROFILE_ADDR_CP = 1 << 4,
    CST_PROFILE_ADDR_WP = 1 << 5,
};

// The slotted families of an instruction position: slot k of a family is the k-th load, store,
// destination or operand.
enum SlotFamily : unsigned int {
    SLOT_LOAD_ADDR, SLOT_STORE_ADDR, SLOT_LOAD_SIZE, SLOT_STORE_SIZE, SLOT_LOAD_DATA,
    SLOT_STORE_DATA, SLOT_DST_REG, SLOT_DST_REG_WIDTH, SLOT_SRC_LANE_MASK, SLOT_DST_LANE_MASK,
    SLOT_LOAD_DATA_LANE_MASK, SLOT_STORE_DATA_LANE_MASK, SLOT_LOAD_PPAGE, SLOT_STORE_PPAGE,
    SLOT_FAMILIES,
};

const char *const SLOT_FAMILY_NAMES[SLOT_FAMILIES] = {
    "CST_FID_LOAD_ADDR", "CST_FID_STORE_ADDR", "CST_FID_LOAD_SIZE", "CST_FID_STORE_SIZE",
    "CST_FID_LOAD_DATA", "CST_FID_STORE_DATA", "CST_FID_DST_REG", "CST_FID_DST_REG_WIDTH",
    "CST_FID_SRC_LANE_MASK", "CST_FID_DST_LANE_MASK", "CST_FID_LOAD_DATA_LANE_MASK",
    "CST_FID_STORE_DATA_LANE_MASK", "CST_FID_LOAD_PPAGE", "CST_FID_STORE_PPAGE",
};

// The field ids.  The branch outcome comes first, then the other fields nearly every
// instruction with a memory access or a flags write carries.
// PLAN format §a: "Both are emitted on nearly every record, so the writer assigns them the IDs
// whose ULEB128 encoding is one byte"
// Slot k of slotted family f is FID_SLOTS + k * SLOT_FAMILIES + f, so the first eight slots of
// every family are one byte on the wire.
// PLAN format §5.1: "The slot-family layout is **interleaved by slot** (slot ``k`` of every
// family is co-located in the ID space)"
// The instruction-metadata fields and the block's fields follow the slots; the raised positions
// of a block are a slotted family of their own, slot k at FID_BB_FAULT_INSNS + k.
// PLAN format §j: "with a new block singleton ``CST_FID_BB_N_FAULTS`` carrying the count"
enum FieldId : uint32_t {
    CST_FID_BRANCH_TAKEN,
    CST_FID_BRANCH_TARGET,
    CST_FID_N_LOADS,
    CST_FID_N_STORES,
    CST_FID_METAFLAGS,
    FID_SLOTS,
    CST_FID_INSN_BYTES_LO = FID_SLOTS + CST_FID_SLOT_COUNT * SLOT_FAMILIES,
    CST_FID_INSN_BYTES_HI,
    CST_FID_INSN_OPCODE,
    CST_FID_INSN_BRANCH_TYPE,
    CST_FID_INSN_FLAGS,
    CST_FID_INSN_IMMEDIATE,
    CST_FID_INSN_SIZE,
    CST_FID_EXTENDED,
    CST_FID_BB_START,
    CST_FID_BB_STOP,
    CST_FID_BB_FLAGS,
    CST_FID_BB_FAULT_DEPTH,
    CST_FID_BB_N_FAULTS,
    FID_BB_FAULT_INSNS,
};

// ---- the names ----

// A value and the name the trace gives it: the name is the enumerator's own spelling.
struct Name {
    uint64_t value;
    const char *name;
};

#define NAMED(id) { uint64_t(id), #id }

const Name OPCODES[] = {
    NAMED(GEN_OP_UNKNOWN), NAMED(GEN_OP_INT_ADD), NAMED(GEN_OP_INT_SUB), NAMED(GEN_OP_INT_MUL),
    NAMED(GEN_OP_INT_DIV), NAMED(GEN_OP_AND), NAMED(GEN_OP_OR), NAMED(GEN_OP_XOR),
    NAMED(GEN_OP_NOT), NAMED(GEN_OP_SHL), NAMED(GEN_OP_SHR), NAMED(GEN_OP_ROL),
    NAMED(GEN_OP_ROR), NAMED(GEN_OP_BITMANIP), NAMED(GEN_OP_MOV), NAMED(GEN_OP_LOAD),
    NAMED(GEN_OP_STORE), NAMED(GEN_OP_PUSH), NAMED(GEN_OP_POP), NAMED(GEN_OP_LEA),
    NAMED(GEN_OP_MOVSX), NAMED(GEN_OP_MOVZX), NAMED(GEN_OP_XCHG), NAMED(GEN_OP_CMP),
    NAMED(GEN_OP_TEST), NAMED(GEN_OP_BRANCH), NAMED(GEN_OP_RET), NAMED(GEN_OP_FP_ADD),
    NAMED(GEN_OP_FP_SUB), NAMED(GEN_OP_FP_MUL), NAMED(GEN_OP_FP_DIV), NAMED(GEN_OP_FP_SQRT),
    NAMED(GEN_OP_FP_MOV), NAMED(GEN_OP_FP_CVT), NAMED(GEN_OP_FP_CMP), NAMED(GEN_OP_VEC_ADD),
    NAMED(GEN_OP_VEC_SUB), NAMED(GEN_OP_VEC_MUL), NAMED(GEN_OP_VEC_DIV), NAMED(GEN_OP_VEC_SQRT),
    NAMED(GEN_OP_VEC_MOV), NAMED(GEN_OP_VEC_LOAD), NAMED(GEN_OP_VEC_STORE),
    NAMED(GEN_OP_VEC_SHUF), NAMED(GEN_OP_VEC_LOGIC), NAMED(GEN_OP_NOP), NAMED(GEN_OP_SYSCALL),
    NAMED(GEN_OP_FENCE), NAMED(GEN_OP_CMOV), NAMED(GEN_OP_SETCC), NAMED(GEN_OP_NEG),
    NAMED(GEN_OP_INC), NAMED(GEN_OP_DEC), NAMED(GEN_OP_INT_MADD), NAMED(GEN_OP_INT_MSUB),
    NAMED(GEN_OP_FP_MADD), NAMED(GEN_OP_FP_MSUB), NAMED(GEN_OP_VEC_MADD), NAMED(GEN_OP_VEC_MSUB),
    NAMED(GEN_OP_PREFETCH), NAMED(GEN_OP_CACHE_FLUSH), NAMED(GEN_OP_TLB_FLUSH),
    NAMED(GEN_OP_VEC_PREFETCH), NAMED(GEN_OP_INT_ALU_SHORT), NAMED(GEN_OP_INT_ALU_LONG),
    NAMED(GEN_OP_FP_ALU_SHORT), NAMED(GEN_OP_FP_ALU_LONG), NAMED(GEN_OP_VEC_ALU_SHORT),
    NAMED(GEN_OP_VEC_ALU_LONG),
};

// PLAN format §Stability: "A writer MUST emit a map entry for every numeric value that appears
// anywhere in the trace; a value with no entry is malformed."
static_assert(std::size(OPCODES) == GEN_OP_VEC_ALU_LONG + 1, "an opcode has no name");

const Name BRANCH_TYPES[] = {
    NAMED(BRANCH_NONE), NAMED(BRANCH_DIRECT), NAMED(BRANCH_INDIRECT), NAMED(BRANCH_SYSCALL),
    NAMED(BRANCH_ERET), NAMED(BRANCH_REP),
};

const Name HEADER_FLAGS[] = {
    NAMED(CST_FLAG_MEM_DATA), NAMED(CST_FLAG_REG_DATA), NAMED(CST_FLAG_PROFILE),
    NAMED(CST_FLAG_WP), NAMED(CST_FLAG_FAULT),
};

const Name INSN_FLAGS[] = {
    NAMED(CST_INSN_FLAG_BRANCH_COND), NAMED(CST_INSN_FLAG_HAS_IMM), NAMED(CST_INSN_FLAG_ATOMIC),
    NAMED(CST_INSN_FLAG_CALL), NAMED(CST_INSN_FLAG_VEC), NAMED(CST_INSN_FLAG_LANE_PARALLEL),
    NAMED(CST_INSN_FLAG_HAS_DEP_BLOCK), NAMED(CST_INSN_FLAG_RETURN), NAMED(CST_INSN_FLAG_SYSTEM),
};

const Name DEP_BLOCK_FLAGS[] = { NAMED(CST_DEP_BLOCK_HAS_REG), NAMED(CST_DEP_BLOCK_HAS_ADDR) };

const Name BODY_TAGS[] = {
    NAMED(BODY_TAG_END), NAMED(BODY_TAG_ENTRY), NAMED(BODY_TAG_THREAD_SWITCH),
    NAMED(BODY_TAG_IFRAME), NAMED(BODY_TAG_REGFILE), NAMED(BODY_TAG_SPACE_SWITCH),
    NAMED(BODY_TAG_DEVIO_START), NAMED(BODY_TAG_DEVIO_STOP),
};

const Name BB_FLAGS[] = {
    NAMED(CST_BB_FLAG_SYNTHETIC_FAULT), NAMED(CST_BB_FLAG_TRANSLATION_UNAVAIL),
    NAMED(CST_BB_FLAG_WP_FIRST_TARGET_UNAVAIL), NAMED(CST_BB_FLAG_THREAD_END),
    NAMED(CST_BB_FLAG_BRANCH_UNRESOLVED),
};

const Name META_FLAGS[] = {
    NAMED(CST_METAFLAGS_Z), NAMED(CST_METAFLAGS_N), NAMED(CST_METAFLAGS_C),
    NAMED(CST_METAFLAGS_V), NAMED(CST_METAFLAGS_P),
};

const Name ACCESS_PATTERNS[] = {
    NAMED(CST_PAT_NONE), NAMED(CST_PAT_REGULAR), NAMED(CST_PAT_IRREGULAR), NAMED(CST_PAT_RANDOM),
};

const Name PROFILE_FLAGS[] = { NAMED(CST_PROFILE_ADDR_CP), NAMED(CST_PROFILE_ADDR_WP) };

// The fields that are one id each.
const Name SINGLE_FIELDS[] = {
    NAMED(CST_FID_BRANCH_TAKEN), NAMED(CST_FID_BRANCH_TARGET), NAMED(CST_FID_N_LOADS),
    NAMED(CST_FID_N_STORES), NAMED(CST_FID_METAFLAGS), NAMED(CST_FID_INSN_BYTES_LO),
    NAMED(CST_FID_INSN_BYTES_HI), NAMED(CST_FID_INSN_OPCODE), NAMED(CST_FID_INSN_BRANCH_TYPE),
    NAMED(CST_FID_INSN_FLAGS), NAMED(CST_FID_INSN_IMMEDIATE), NAMED(CST_FID_INSN_SIZE),
    NAMED(CST_FID_EXTENDED), NAMED(CST_FID_BB_START), NAMED(CST_FID_BB_STOP),
    NAMED(CST_FID_BB_FLAGS), NAMED(CST_FID_BB_FAULT_DEPTH), NAMED(CST_FID_BB_N_FAULTS),
};

// A register id, or a bank of them whose slot n is the stem with n appended, as reference.rst
// "Register IDs" names them.  `count` is 0 for a register that is no bank.
struct RegName {
    uint8_t first;
    uint8_t count;
    const char *stem;
};

#define BANK(stem, count) { stem##0, count, #stem }
#define ONE(id) { id, 0, #id }

const RegName REG_NAMES[] = {
    ONE(REG_NONE), BANK(REG_GPR, 60), BANK(REG_ACCHI, 4), BANK(REG_FPR, 64), BANK(REG_VEC, 64),
    BANK(REG_PRED, 32), BANK(REG_SEG, 6), ONE(REG_CTRL), ONE(REG_DEBUG), BANK(REG_BOUND, 4),
    BANK(REG_ACC, 4), ONE(REG_ZERO), ONE(REG_MATRIX), ONE(REG_SYS), ONE(REG_FCSR),
    ONE(REG_VCTRL), ONE(REG_TLS), ONE(REG_VSTART), ONE(REG_DSPCTRL), ONE(REG_VCSR), ONE(REG_SP),
    ONE(REG_FLAGS), ONE(REG_PC), ONE(REG_LR), ONE(REG_FP_REG),
};

// ---- bytes ----

// A run of a member's bytes in the making.
// PLAN format §Intro: "All multi-byte fixed-width integers are little-endian. Variable-width
// integers use DWARF-style LEB128:"
struct Out {
    Buffer bytes;

    void u8(uint8_t value) { bytes.push_back(value); }

    void fixed(uint64_t value, unsigned int n)
    {
        for (unsigned int i = 0; i < n; i++) {
            bytes.push_back(uint8_t(value >> (8 * i)));
        }
    }

    void uleb(uint64_t value)
    {
        do {
            uint8_t byte = value & 0x7f;

            value >>= 7;
            bytes.push_back(value != 0 ? byte | 0x80 : byte);
        } while (value != 0);
    }

    void sleb(int64_t value)
    {
        for (bool more = true; more;) {
            uint8_t byte = value & 0x7f;

            value >>= 7;
            more = !((value == 0 && !(byte & 0x40)) || (value == -1 && (byte & 0x40)));
            bytes.push_back(more ? byte | 0x80 : byte);
        }
    }

    // PLAN format §Intro: "Same continuation-bit format as ULEB; decoders accumulate into 8
    // limbs instead of one."
    void wide(std::vector<uint64_t> limbs)
    {
        bool more = true;

        while (more) {
            uint8_t byte = limbs.empty() ? 0 : limbs[0] & 0x7f;

            more = false;
            for (size_t i = 0; i < limbs.size(); i++) {
                uint64_t above = i + 1 < limbs.size() ? limbs[i + 1] << 57 : 0;

                limbs[i] = limbs[i] >> 7 | above;
                more = more || limbs[i] != 0;
            }
            bytes.push_back(more ? byte | 0x80 : byte);
        }
    }

    // PLAN format §Intro: "Strings are length-prefixed UTF-8 byte strings:"
    void str(const std::string &text)
    {
        uleb(text.size());
        bytes.insert(bytes.end(), text.begin(), text.end());
    }

    void raw(const Buffer &more) { bytes.insert(bytes.end(), more.begin(), more.end()); }

    // PLAN format §Intro: "Length-prefixed sections use the same shape:"
    void section(const Out &payload)
    {
        uleb(payload.bytes.size());
        raw(payload.bytes);
    }
};

Buffer magic()
{
    Out out;

    out.fixed(CST_MAGIC, 4);
    return out.bytes;
}

// ---- the encoding maps ----

struct Map {
    const char *name;
    std::vector<std::pair<uint64_t, std::string>> entries;
};

template <size_t N> Map names_of(const char *name, const Name (&rows)[N])
{
    Map map{ name, {} };

    for (const Name &row : rows) {
        map.entries.emplace_back(row.value, row.name);
    }
    return map;
}

Map reg_map()
{
    Map map{ "reg", {} };

    for (const RegName &reg : REG_NAMES) {
        if (reg.count == 0) {
            map.entries.emplace_back(reg.first, reg.stem);
        }
        for (unsigned int n = 0; n < reg.count; n++) {
            map.entries.emplace_back(reg.first + n, reg.stem + std::to_string(n));
        }
    }
    return map;
}

// PLAN format §3.1: "A slotted family contributes one ``(value, name)`` pair per slot, so the
// ``field_id`` map is the one section whose size tracks ``CST_FID_SLOT_COUNT``"
Map field_id_map()
{
    Map map = names_of("field_id", SINGLE_FIELDS);

    for (unsigned int k = 0; k < CST_FID_SLOT_COUNT; k++) {
        std::string slot = std::to_string(k);

        for (unsigned int f = 0; f < SLOT_FAMILIES; f++) {
            uint64_t fid = FID_SLOTS + k * SLOT_FAMILIES + f;

            map.entries.emplace_back(fid, SLOT_FAMILY_NAMES[f] + slot);
        }
        map.entries.emplace_back(FID_BB_FAULT_INSNS + k, "CST_FID_BB_FAULT_INSN" + slot);
    }
    return map;
}

// The header's flags: the physical pages' one with their capture active, and not otherwise.
// PLAN format §2: "its name is present in the ``header_flag`` map only when physical-page
// capture is active"
Map header_flag_map(bool physaddr)
{
    Map map = names_of("header_flag", HEADER_FLAGS);

    if (physaddr) {
        map.entries.emplace_back(CST_FLAG_PHYSADDR, "CST_FLAG_PHYSADDR");
    }
    return map;
}

// PLAN format §3.1: "The writer populates each map with its full canonical name set"
Out maps_section(bool physaddr)
{
    const Map maps[] = {
        names_of("opcode", OPCODES),
        names_of("branch_type", BRANCH_TYPES),
        reg_map(),
        field_id_map(),
        header_flag_map(physaddr),
        names_of("insn_flag", INSN_FLAGS),
        names_of("dep_block_flag", DEP_BLOCK_FLAGS),
        names_of("body_tag", BODY_TAGS),
        names_of("bb_flag", BB_FLAGS),
        names_of("metaflags", META_FLAGS),
        names_of("mem_access_pattern", ACCESS_PATTERNS),
        names_of("profile_flag", PROFILE_FLAGS),
    };
    Out out;

    out.uleb(std::size(maps));
    for (const Map &map : maps) {
        out.str(map.name);
        out.uleb(map.entries.size());
        for (const auto &entry : map.entries) {
            out.uleb(entry.first);
            out.str(entry.second);
        }
    }
    return out;
}

// ---- a template ----

// PLAN 04 §3.10: "`branch_type = kind` (SELFLOOP written as `REP`), `flags` (`BRANCH_COND` from
// `CONDITIONAL`, `CALL`, `RETURN`, `HAS_IMM`, `ATOMIC` from the opcode class, `VEC`,
// `LANE_PARALLEL`"
BranchType branch_type(Kind kind)
{
    switch (kind) {
    case KIND_NONE:
        return BRANCH_NONE;
    case KIND_DIRECT:
        return BRANCH_DIRECT;
    case KIND_INDIRECT:
        return BRANCH_INDIRECT;
    case KIND_SYSCALL:
        return BRANCH_SYSCALL;
    case KIND_ERET:
        return BRANCH_ERET;
    case KIND_SELFLOOP:
        return BRANCH_REP;
    }
    return BRANCH_NONE;
}

// A flag's bit where the fact it states holds.
unsigned int when(bool fact, unsigned int bit)
{
    return fact ? bit : 0;
}

bool any_bit(const std::vector<uint64_t> &masks)
{
    return std::any_of(masks.begin(), masks.end(), [](uint64_t limb) { return limb != 0; });
}

// A dependency map with no bit in it states nothing, and the instruction carries no block: a
// reader then takes every destination and store to depend on every source and load.
// PLAN 04 §3.10: "`HAS_DEP_BLOCK` when any dep bit is set, `SYSTEM` from `t.system`"
uint16_t insn_flags(const Template &t, const Insn &insn)
{
    const Dep &dep = insn.dep;
    bool has_dep = any_bit(dep.dst_dep) || any_bit(dep.store_data_dep) ||
                   any_bit(dep.load_addr_dep) || any_bit(dep.store_addr_dep);
    uint16_t flags = 0;

    flags |= when(insn.flags & FLAG_CONDITIONAL, CST_INSN_FLAG_BRANCH_COND);
    flags |= when(insn.flags & FLAG_CALL, CST_INSN_FLAG_CALL);
    flags |= when(insn.flags & FLAG_RETURN, CST_INSN_FLAG_RETURN);
    flags |= when(insn.has_imm, CST_INSN_FLAG_HAS_IMM);
    flags |= when(insn.atomic, CST_INSN_FLAG_ATOMIC);
    flags |= when(insn.has_vec, CST_INSN_FLAG_VEC);
    flags |= when(insn.has_vec && insn.vec.lane_parallel, CST_INSN_FLAG_LANE_PARALLEL);
    flags |= when(has_dep, CST_INSN_FLAG_HAS_DEP_BLOCK);
    flags |= when(t.system, CST_INSN_FLAG_SYSTEM);
    return flags;
}

// Mask `index` of one of the map's four arrays, as P1 states it: its bits name the sources,
// then the load positions, then the immediate.
// PLAN 03 §P1: "bits index src[], then load positions, then imm"
std::vector<uint64_t> mask_of(const Dep &dep, const std::vector<uint64_t> &masks, size_t index)
{
    auto first = masks.begin() + index * dep.limbs;

    return std::vector<uint64_t>(first, first + dep.limbs);
}

// The same mask as the wire lays out an address mask: the sources keep their bits and the
// immediate's bit follows them.
// PLAN format §6: "Address masks omit the load-data bits because addresses are computed before
// any load fires:"
std::vector<uint64_t> address_mask(const Insn &insn, std::vector<uint64_t> mask)
{
    size_t n_src = insn.src.size();
    size_t imm = n_src + insn.n_loads;
    bool on_imm = mask[imm / 64] >> (imm % 64) & 1;

    for (size_t bit = n_src; bit < mask.size() * 64; bit++) {
        mask[bit / 64] &= ~(uint64_t(1) << (bit % 64));
    }
    if (on_imm) {
        mask[n_src / 64] |= uint64_t(1) << (n_src % 64);
    }
    return mask;
}

// Both halves are written whenever the block is: a mask of the map with no bit is a statement
// too, that nothing feeds what it describes.
// PLAN format §Step4: "dep_block_flags : u8 ; dep_block_flag bits"
void dep_block(Out &out, const Insn &insn)
{
    const Dep &dep = insn.dep;

    out.u8(CST_DEP_BLOCK_HAS_REG | CST_DEP_BLOCK_HAS_ADDR);
    for (size_t d = 0; d < insn.dst.size(); d++) {
        out.wide(mask_of(dep, dep.dst_dep, d));
    }
    for (size_t s = 0; s < insn.n_stores; s++) {
        out.wide(mask_of(dep, dep.store_data_dep, s));
    }
    for (size_t l = 0; l < insn.n_loads; l++) {
        out.wide(address_mask(insn, mask_of(dep, dep.load_addr_dep, l)));
    }
    for (size_t s = 0; s < insn.n_stores; s++) {
        out.wide(address_mask(insn, mask_of(dep, dep.store_addr_dep, s)));
    }
}

// PLAN format §Step4: "pc_delta : ULEB ; abs PC = prev_pc + pc_delta"
void insn_descriptor(Out &out, const Template &t, const Insn &insn, uint64_t prev_pc)
{
    uint16_t flags = insn_flags(t, insn);

    out.uleb(insn.pc - prev_pc);
    out.u8(insn.opcode);
    out.u8(branch_type(insn.kind));
    out.fixed(flags, 2);
    out.u8(uint8_t(insn.src.size()));
    out.u8(uint8_t(insn.dst.size()));
    for (const RegRef &reg : insn.src) {
        out.u8(reg.id);
    }
    for (const RegRef &reg : insn.dst) {
        out.u8(reg.id);
    }
    out.u8(uint8_t(insn.n_loads));
    out.u8(uint8_t(insn.n_stores));
    if (insn.has_imm) {
        out.sleb(insn.imm);
    }
    out.u8(uint8_t(insn.bytes.size()));
    out.raw(insn.bytes);
    if (flags & CST_INSN_FLAG_HAS_DEP_BLOCK) {
        dep_block(out, insn);
    }
}

// PLAN format §f: "the §6 template payload WITHOUT n_targets / target_pc[] and WITHOUT the
// profile block (both are close-time sums)"
Out template_payload(const Template &t)
{
    Out out;
    uint64_t prev_pc = t.start_pc;

    out.uleb(t.id);
    out.uleb(t.start_pc);
    out.uleb(t.insns.size());
    // PLAN format §Conformance: "``fall_through_pc`` (0 if the last insn is not a branch)"
    out.uleb(t.complete() ? t.fall_through_pc() : 0);
    out.str(t.symbol);
    for (const Insn *insn : t.insns) {
        insn_descriptor(out, t, *insn, prev_pc);
        prev_pc = insn->pc;
    }
    return out;
}

// ---- the header ----

// What header() is told of the segment, kept until the member is written.
struct Head {
    uint64_t start_insn = 0;
    uint64_t total_target_insns = 0;
    double weight = 0.0;
    std::string command;
    std::string datetime;
    std::string comment;
    std::string target_name;
};

TraceISA isa_of(const std::string &target_name)
{
    static const std::pair<const char *, TraceISA> targets[] = {
        { "x86_64", TRACE_ISA_X86 }, { "aarch64", TRACE_ISA_AARCH64 },
        { "riscv64", TRACE_ISA_RISCV }, { "mipsel", TRACE_ISA_MIPS },
    };

    for (const auto &target : targets) {
        if (target_name == target.first) {
            return target.second;
        }
    }
    return TRACE_ISA_UNKNOWN;
}

// What the options let the body carry.  CST_FLAG_PROFILE and CST_FLAG_FAULT state what the
// entry path writes, a profile block and a nesting depth, and are set with it.
// PLAN format §2: "The MEM_DATA / REG_DATA / PHYSADDR / FAULT bits are advisory hints about
// field families"
uint8_t header_flags(const Options &options)
{
    uint8_t flags = 0;

    flags |= when(options.memdata || (options.wp && options.wp_memdata), CST_FLAG_MEM_DATA);
    flags |= when(options.regdata || (options.wp && options.wp_regdata), CST_FLAG_REG_DATA);
    flags |= when(options.wp, CST_FLAG_WP);
    flags |= when(options.physaddr, CST_FLAG_PHYSADDR);
    return flags;
}

std::string now_utc()
{
    char text[32];
    std::time_t now = std::time(nullptr);
    struct tm parts;

    gmtime_r(&now, &parts);
    std::strftime(text, sizeof(text), "%Y-%m-%dT%H:%M:%SZ", &parts);
    return text;
}

// PLAN format §f: "num_templates ULEB equals the member's payload count"
// PLAN 03 §T9: "`target_pc[]` in first-seen order; profile `taken_cp[k] = count`,
// `nottaken_cp[k] = runs − count`, `exec_cp = runs`"
void trailer(Out &out, const std::vector<const Template *> &written)
{
    out.uleb(written.size());
    for (const Template *t : written) {
        out.uleb(t->id);
        out.uleb(t->targets.size());
        for (const auto &target : t->targets) {
            out.uleb(target.first);
        }
    }
}

// The body's records and the mappings member are not written yet: the body opens and ends
// with nothing between.  Nothing calls for a record before the entry path lands, and a call
// that did would otherwise lose a fact without a word.
// PLAN 02 §8.6: "a trace that lost bytes never presents as complete"
[[noreturn]] void not_written(const char *record)
{
    std::fprintf(stderr, "champsim_tracer: the .cst encoder does not write %s yet\n", record);
    std::abort();
}

} // namespace

struct CstEncoder::Impl {
    Writer &writer;
    const Options &options;
    TraceISA isa;
    Head head;
    // The templates handed over, in that order: the trailer names each of them.
    // PLAN format §f: "a template present in the member and absent from the trailer, or the
    // reverse, is a malformed trace"
    std::vector<const Template *> written;
};

// The body and the templates members open on their magics; the records and the templates
// follow as they are handed over.
// PLAN 04 §3.10: "Each member is handed to the writer as a stream."
// PLAN format §Step5: "The body member is bracketed by two ``CST_MAGIC`` markers; the"
CstEncoder::CstEncoder(Writer &writer, const Options &options, const std::string &target_name)
    : impl_(new Impl{ writer, options, isa_of(target_name), Head(), {} })
{
    writer.write(Member::BODY, magic());
    writer.write(Member::TEMPLATES, magic());
}

CstEncoder::~CstEncoder() = default;

// `target_name` is the header's name for what was traced, the user's `program`.
// PLAN 02 §8.6: "provenance in every header (`program`, `comment`, the QEMU command line, the
// ISA)"
void CstEncoder::header(const Segment &segment, const Options &options,
                        const std::string &command)
{
    const Window &window = segment.window;
    Head &head = impl_->head;
    bool bounded = window.stop != std::numeric_limits<uint64_t>::max();

    head.start_insn = window.start;
    // PLAN format §3: "``total_target_insns`` is the configured length of the segment"
    head.total_target_insns = bounded ? window.stop - window.start : 0;
    head.weight = segment.weight.value_or(0.0);
    head.command = command;
    head.datetime = now_utc();
    head.comment = options.comment;
    head.target_name = options.program;
}

void CstEncoder::tmpl(const Template &t)
{
    Out framed;

    framed.section(template_payload(t));
    impl_->writer.write(Member::TEMPLATES, std::move(framed.bytes));
    impl_->written.push_back(&t);
}

// The templates member closes on its magic, and the header member is written whole.
// PLAN format §Step2: "2.7 simpoint_weight : f64_le ; raw little-endian IEEE-754"
void CstEncoder::finish()
{
    const Head &head = impl_->head;
    uint64_t weight_bits = 0;
    Out out;

    impl_->writer.write(Member::TEMPLATES, magic());
    std::memcpy(&weight_bits, &head.weight, sizeof(weight_bits));
    out.fixed(CST_MAGIC, 4);
    out.u8(impl_->isa);
    out.u8(header_flags(impl_->options));
    out.uleb(head.start_insn);
    // A warmup is a SimPoint region's, recorded with its schedule; no other window holds one.
    // PLAN format §3: "it is zero outside simpoint mode and on simpoint runs with no warmup
    // configured"
    out.uleb(0);
    out.uleb(head.total_target_insns);
    out.fixed(weight_bits, 8);
    out.str(head.command);
    out.str(head.datetime);
    out.str(head.comment);
    out.str(head.target_name);
    out.section(maps_section(impl_->options.physaddr));
    // PLAN format §Step2: "0 = the boundary sits before the first entry: no warmup applies to
    // the segment"
    out.uleb(0);
    trailer(out, impl_->written);
    impl_->writer.write(Member::HEADER, std::move(out.bytes));
}

void CstEncoder::entry(const Entry &)
{
    not_written("an entry");
}

void CstEncoder::iframe(const Entry &)
{
    not_written("an IFRAME");
}

void CstEncoder::thread_switch(const Thread &)
{
    not_written("a thread switch");
}

void CstEncoder::space_switch(uint32_t, std::optional<uint64_t>)
{
    not_written("a space switch");
}

void CstEncoder::regfile(const Thread &, const RegFile &)
{
    not_written("a register file");
}

void CstEncoder::devio_start(const DevioRequest &, const Thread *)
{
    not_written("a device request");
}

void CstEncoder::devio_stop(uint64_t)
{
    not_written("a device request's completion");
}

void CstEncoder::mappings(const Mappings &)
{
    not_written("the mappings member");
}

// The body closes on its END record and its second magic, the mark a reader tells a whole
// body from a truncated one by.
// PLAN format §1: "``num_entries`` must match the number of ``BODY_TAG_ENTRY`` records seen."
// PLAN format §Step7: "After Step 6 finishes (BODY_TAG_END was consumed), read 4 more"
void CstEncoder::end(uint64_t entries)
{
    Out out;

    out.u8(BODY_TAG_END);
    out.uleb(entries);
    out.fixed(CST_MAGIC, 4);
    impl_->writer.write(Member::BODY, std::move(out.bytes));
}

} // namespace champsim_tracer
