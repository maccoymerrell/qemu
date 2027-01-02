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
// The entry path follows them: what an execution of a block states is staged as fields,
// and a section carries the fields whose values are not the ones a reader already holds.
// PLAN format §5: "delta = current_value - baseline, modulo 2**512"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iterator>
#include <limits>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

// PLAN 03 §T9: "`Entry.ctx.thread, space` differing from the previous entry's"
#include "champsim_tracer_context.h"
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
};

// PLAN format §4.1b: "carries none, and their names are omitted from the ``body_tag`` encoding"
const Name DEVIO_TAGS[] = { NAMED(BODY_TAG_DEVIO_START), NAMED(BODY_TAG_DEVIO_STOP) };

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

// A field's value: up to 512 bits, least significant limb first.
// PLAN format §5: "Scalar values are little-endian unsigned integers with a 512-bit cap."
using Wide = std::array<uint64_t, 8>;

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

    // The same bytes for a signed value: the last byte's 0x40 bit is its sign.
    // PLAN format §Step6: "delta : SLEB_WIDE (up to 512 bits, signed; same shape as
    // ULEB_WIDE but the high bit of the last byte's payload extends the sign)"
    void swide(Wide value)
    {
        uint64_t sign = value.back() >> 63 ? ~uint64_t(0) : 0;
        bool narrow = (value[0] >> 63 ? ~uint64_t(0) : 0) == sign;

        for (size_t i = 1; narrow && i < value.size(); i++) {
            narrow = value[i] == sign;
        }
        // a value its lowest limb holds whole has that limb's bytes
        if (narrow) {
            sleb(int64_t(value[0]));
            return;
        }
        for (bool more = true; more;) {
            uint8_t byte = value[0] & 0x7f;
            bool rest_is_sign = true;

            for (size_t i = 0; i < value.size(); i++) {
                uint64_t above = i + 1 < value.size() ? value[i + 1] : sign;

                value[i] = value[i] >> 7 | above << 57;
                rest_is_sign = rest_is_sign && value[i] == sign;
            }
            more = !(rest_is_sign && bool(byte & 0x40) == (sign != 0));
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

// The body's tags: the device requests' two with the device hook active, and not otherwise.
// PLAN format §4.1b: "tag names appear in the map only when the disk-I/O hook is active (the"
Map body_tag_map(bool devio)
{
    Map map = names_of("body_tag", BODY_TAGS);

    if (devio) {
        for (const Name &row : DEVIO_TAGS) {
            map.entries.emplace_back(row.value, row.name);
        }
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
Out maps_section(bool devio, bool physaddr)
{
    const Map maps[] = {
        names_of("opcode", OPCODES),
        names_of("branch_type", BRANCH_TYPES),
        reg_map(),
        field_id_map(),
        header_flag_map(physaddr),
        names_of("insn_flag", INSN_FLAGS),
        names_of("dep_block_flag", DEP_BLOCK_FLAGS),
        body_tag_map(devio),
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
    uint64_t warmup_insns = 0;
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
// entry path wrote, a profile block and a nesting depth, and are set where the header is.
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

// ---- field state ----

Wide wide_of(uint64_t value)
{
    Wide wide{};

    wide[0] = value;
    return wide;
}

// PLAN format §Step6: "Each `bytes[width]` payload is little-endian (the producer normalises
// from target byte order before write)"
Wide wide_of(const uint8_t *bytes, size_t len)
{
    Wide wide{};

    for (size_t i = 0; i < len && i < 8 * wide.size(); i++) {
        wide[i / 8] |= uint64_t(bytes[i]) << (8 * (i % 8));
    }
    return wide;
}

// PLAN format §5: "delta = current_value - baseline, modulo 2**512"
Wide minus(const Wide &a, const Wide &b)
{
    Wide out;
    bool borrow = false;

    for (size_t i = 0; i < out.size(); i++) {
        out[i] = a[i] - b[i] - borrow;
        borrow = a[i] < b[i] || (a[i] == b[i] && borrow);
    }
    return out;
}

// One cell: the last value written at a position and a field of a template.
struct Cell {
    uint64_t key;                           // the position above the field id
    Wide value;
};

uint64_t key_of(uint32_t ipos, uint32_t fid)
{
    return uint64_t(ipos) << 32 | fid;
}

bool same(const Wide &a, const Wide &b)
{
    uint64_t differs = 0;

    for (size_t i = 0; i < a.size(); i++) {
        differs |= a[i] ^ b[i];
    }
    return differs == 0;
}

// The cells of one template in one layer, ascending by key.  The fields of a block come in that
// order, so a section is one walk along them.
// PLAN format §5: "Writers MUST emit records in non-descending ``(ipos, fid)`` order."
using Cells = std::vector<Cell>;

// The first of `cells` at or behind `key`, from `from` on.  The next field of a block is most
// often the next cell; a block that ran in part passes over the cells of the rest.
size_t seek(const Cells &cells, size_t from, uint64_t key)
{
    for (size_t near = from + 8; from < cells.size() && cells[from].key < key; from++) {
        if (from == near) {
            auto at = std::lower_bound(cells.begin() + from, cells.end(), key,
                                       [](const Cell &c, uint64_t k) { return c.key < k; });
            return at - cells.begin();
        }
    }
    return from;
}

// Whether `cells` hold a cell at `key`: looked for from `*at` on, which is left at it, or at
// the first cell behind it.
bool holds(const Cells &cells, size_t *at, uint64_t key)
{
    *at = seek(cells, *at, key);
    return *at < cells.size() && cells[*at].key == key;
}

// The cells a section writes and those it falls back to: none for the correct path, the
// correct path's for the wrong path.
// PLAN format §5: "WP records lookup the WP overlay first, fall back to the CP overlay on miss,
// then to the field's template default."
struct Layers {
    Cells *top;
    const Cells *under;
};

// The delta state: what a reader holds of every field once it has read what was written.  The
// correct path's cells are kept template by template.  The wrong path's lie over them for one
// chain: a template takes the next of `over` when the chain first writes it, and the next chain
// takes them again from the first, so the overlay holds nothing of an earlier chain and its
// storage is kept from chain to chain.
// PLAN format §5: "Scalar delta records update persistent field state. State is keyed by
// ``(template_id, ins_pos, field_id)``"
// PLAN 04 §3.10: "one table per field id for the correct path, one overlay for the wrong path,
// lookup `wp → cp → default`, the overlay cleared per chain"
struct Delta {
    struct Kept {
        Cells cp;
        uint64_t chain = 0;                 // the chain that holds overlay cells of the template
        size_t over = 0;                    // and which of `over` they are
    };
    std::unordered_map<uint32_t, Kept> kept;
    std::vector<Cells> over;
    size_t taken = 0;                       // how many of `over` the chain in hand has taken
    uint64_t chain = 0;                     // the chains begun

    void begin_chain()
    {
        chain++;
        taken = 0;
    }

    Layers correct(uint32_t tid) { return Layers{ &kept[tid].cp, nullptr }; }

    // The layers of a block of the chain in hand.  They hold until the next block's are asked
    // for.
    Layers wrong(uint32_t tid)
    {
        Kept &of = kept[tid];

        if (of.chain != chain) {
            of.chain = chain;
            of.over = taken++;
            if (over.size() < taken) {
                over.emplace_back();
            }
            over[of.over].clear();
        }
        return Layers{ &over[of.over], &of.cp };
    }
};

// One value an execution states: a field of an instruction, or of the block at the position
// past its last instruction.
struct Fact {
    uint32_t ipos;
    uint32_t fid;
    Wide value;
};

uint32_t slot_fid(SlotFamily family, unsigned int slot)
{
    return FID_SLOTS + slot * SLOT_FAMILIES + family;
}

// Whether `fid` is the datum of a memory access: a slot of the load or the store data family.
// PLAN format §5.3: "by the absence of the ``LOAD_DATA[k]`` / ``STORE_DATA[k]`` field, never
// by its content"
bool is_datum(uint32_t fid)
{
    if (fid < FID_SLOTS || fid >= CST_FID_INSN_BYTES_LO) {
        return false;
    }
    uint32_t family = (fid - FID_SLOTS) % SLOT_FAMILIES;
    return family == SLOT_LOAD_DATA || family == SLOT_STORE_DATA;
}

// The index of the block's terminator, or the block's length where it has none yet.
size_t terminator_index(const Template &t)
{
    const Insn *term = t.terminator();

    return std::find(t.insns.begin(), t.insns.end(), term) - t.insns.begin();
}

// The canonical flags byte of a flags-register value, on the ISAs that have the register.
// PLAN 04 §3.10: "`METAFLAGS` from the `FLAGS`-role destination's value by the per-ISA bit map
// of reference.rst"
bool metaflags(TraceISA isa, uint64_t flags, uint8_t *byte)
{
    struct Bit {
        unsigned int from;
        MetaFlag to;
    };
    static const Bit x86[] = {
        { 0, CST_METAFLAGS_C }, { 2, CST_METAFLAGS_P }, { 6, CST_METAFLAGS_Z },
        { 7, CST_METAFLAGS_N }, { 11, CST_METAFLAGS_V },
    };
    static const Bit aarch64[] = {
        { 31, CST_METAFLAGS_N }, { 30, CST_METAFLAGS_Z }, { 29, CST_METAFLAGS_C },
        { 28, CST_METAFLAGS_V },
    };
    const Bit *map = isa == TRACE_ISA_X86 ? x86 : aarch64;
    size_t n = isa == TRACE_ISA_X86 ? std::size(x86) : std::size(aarch64);

    if (isa != TRACE_ISA_X86 && isa != TRACE_ISA_AARCH64) {
        return false;
    }
    *byte = 0;
    for (size_t i = 0; i < n; i++) {
        *byte |= when(flags >> map[i].from & 1, map[i].to);
    }
    return true;
}

// The lanes of an operand one access fills or drains: the next active lanes of the operand
// that no earlier access of this execution took, as many as the access holds elements.  Where
// the operand is a register stated once more as memory fills it, `period` is the lanes memory
// holds for it, and each lane taken brings the active lanes a multiple of that above it: an
// element memory holds once fills them all.
// PLAN format §5.1: "bit ``j`` set iff lane ``j`` of the value-receiving vector register takes
// its value from this particular load."
uint64_t take_lanes(uint64_t *left, const Access &a, const Vec &vec, unsigned int period)
{
    unsigned int elements = vec.elem_width ? std::max<uint32_t>(1, a.size / vec.elem_width) : 1;
    uint64_t taken = 0;

    for (; elements != 0 && *left != 0; elements--) {
        for (uint64_t lane = *left & -*left; lane != 0; lane = period < 64 ? lane << period : 0) {
            taken |= *left & lane;
        }
        *left &= ~taken;
    }
    return taken;
}

// The operand an access moves the lanes of: the one its position names, or, where that is a
// register stated once more and none of its lanes is left, the nearest before it that has one.
// Registers an execution fills one after another are stated once more with the first of them
// last, and their positions name that one.
// PLAN format §6: "Among the memops that feed (or drain) the same register, the ``r``-th in
// slot order takes that register's ``r``-th active lane"
size_t moved_operand(const std::vector<uint64_t> &left, size_t operand, size_t n_regs)
{
    while (operand > n_regs && operand < left.size() && left[operand] == 0) {
        operand--;
    }
    return operand;
}

// What is captured of a block: the memory data and the register values of its path.
struct Capture {
    bool memdata;
    bool regdata;
    bool physaddr;
};

// The memory accesses of one executed instruction, slot by slot in each direction.
// PLAN 03 §T9: "`N_LOADS`/`N_STORES`, `LOAD/STORE_ADDR{k}`, `_SIZE{k}`, `_DATA{k}` (memdata; none
// for an `absent` read), `_PPAGE{k}` (physaddr)"
// PLAN format §5.3: "an address and a size are recorded whether or not the value could be"
// PLAN format §5.2: "The access these publish is ADDRESS-ONLY: it occupies a ``LOAD_ADDR`` slot
// and counts in ``N_LOADS``, and its width is 0 with no datum"
void stage_accesses(std::vector<Fact> &facts, uint32_t ipos, const Insn &insn,
                    const EntryInsn &ran, Capture capture)
{
    unsigned int n[2] = { 0, 0 };
    size_t n_src = insn.src.size(), n_regs = n_src + insn.dst.size();
    bool lanes = insn.has_vec && ran.lanes.size() == insn.vec.lanes_per_operand.size();
    std::vector<uint64_t> left(ran.lanes.begin(), ran.lanes.end());

    for (const Access &a : ran.accesses) {
        bool store = a.dir == ACCESS_STORE;
        unsigned int k = n[store];
        unsigned int positions = store ? insn.n_stores : insn.n_loads;

        // PLAN format §5.1: "is a count of *slots present in this entry*, so it never exceeds"
        if (k == CST_FID_SLOT_COUNT) {
            continue;
        }
        n[store]++;
        facts.push_back({ ipos, slot_fid(store ? SLOT_STORE_ADDR : SLOT_LOAD_ADDR, k),
                          wide_of(a.addr) });
        facts.push_back({ ipos, slot_fid(store ? SLOT_STORE_SIZE : SLOT_LOAD_SIZE, k),
                          wide_of(a.size) });
        if (capture.memdata && !a.absent && a.value_len != 0) {
            facts.push_back({ ipos, slot_fid(store ? SLOT_STORE_DATA : SLOT_LOAD_DATA, k),
                              wide_of(a.value, a.value_len) });
        }
        // PLAN format §5.3.1: "the **physical PAGE base** of the access — the physical address
        // masked to the 4 KiB page granule"
        if (capture.physaddr && a.has_phys_page) {
            facts.push_back({ ipos, slot_fid(store ? SLOT_STORE_PPAGE : SLOT_LOAD_PPAGE, k),
                              wide_of(a.phys_page & ~uint64_t(0xfff)) });
        }
        if (lanes && positions != 0) {
            size_t position = std::min(k, positions - 1) + (store ? insn.n_loads : 0);
            size_t named = position < insn.vec.pos_operand.size()
                               ? insn.vec.pos_operand[position] : left.size();
            size_t operand = moved_operand(left, named, n_regs);

            if (operand < left.size()) {
                SlotFamily family = store ? SLOT_STORE_DATA_LANE_MASK : SLOT_LOAD_DATA_LANE_MASK;
                unsigned int held = insn.vec.lanes_per_operand[operand];
                unsigned int period = operand < n_regs || held == 0 ? 64 : held;

                facts.push_back({ ipos, slot_fid(family, k),
                                  wide_of(take_lanes(&left[operand], a, insn.vec, period)) });
            }
        }
    }
    facts.push_back({ ipos, CST_FID_N_LOADS, wide_of(n[0]) });
    facts.push_back({ ipos, CST_FID_N_STORES, wide_of(n[1]) });
    for (size_t k = 0; lanes && k < n_regs && k < CST_FID_SLOT_COUNT; k++) {
        bool dst = k >= n_src;

        facts.push_back({ ipos, slot_fid(dst ? SLOT_DST_LANE_MASK : SLOT_SRC_LANE_MASK,
                                         unsigned(dst ? k - n_src : k)),
                          wide_of(ran.lanes[k]) });
    }
}

// PLAN 03 §T9: "`DST_REG{k}` (regdata); the flags register's value also as `METAFLAGS` (02 §9.3)"
void stage_values(std::vector<Fact> &facts, uint32_t ipos, const Insn &insn,
                  const EntryInsn &ran, TraceISA isa)
{
    for (size_t k = 0; k < insn.dst.size() && k < ran.dst_values.size(); k++) {
        const Value &v = ran.dst_values[k];
        uint64_t low = 0;
        uint8_t byte = 0;

        if (v.len == 0 || k >= CST_FID_SLOT_COUNT) {
            continue;
        }
        facts.push_back({ ipos, slot_fid(SLOT_DST_REG, unsigned(k)), wide_of(v.bytes, v.len) });
        facts.push_back({ ipos, slot_fid(SLOT_DST_REG_WIDTH, unsigned(k)), wide_of(v.len) });
        std::memcpy(&low, v.bytes, std::min<size_t>(v.len, sizeof(low)));
        if (insn.dst[k].id == REG_FLAGS && metaflags(isa, low, &byte)) {
            facts.push_back({ ipos, CST_FID_METAFLAGS, wide_of(byte) });
        }
    }
}

// The fields of one position, those staged from `from` on, in the order a section carries them.
// The positions follow one another as they are staged.
// PLAN format §5: "Writers MUST emit records in non-descending ``(ipos, fid)`` order."
void in_order(std::vector<Fact> &facts, size_t from)
{
    for (size_t i = from + 1; i < facts.size(); i++) {
        for (size_t j = i; j > from && facts[j].fid < facts[j - 1].fid; j--) {
            std::swap(facts[j], facts[j - 1]);
        }
    }
}

// Where the block's terminator went, at its position `term`; false where the entry does not
// say.
// PLAN format §5.6: "A consumer reconstructs the absolute successor as ``branch_pc +
// displacement``"
bool stage_outcome(std::vector<Fact> &facts, const Entry &e, uint32_t term)
{
    if (!e.outcome) {
        return false;
    }
    uint64_t displacement = e.outcome->target - e.tmpl->insns[term]->pc;
    Wide target = wide_of(displacement);

    for (size_t i = 1; i < target.size(); i++) {
        target[i] = int64_t(displacement) < 0 ? ~uint64_t(0) : 0;
    }
    facts.push_back({ term, CST_FID_BRANCH_TAKEN, wide_of(e.outcome->taken) });
    facts.push_back({ term, CST_FID_BRANCH_TARGET, target });
    return true;
}

// Every field an execution of a block states, into `facts` in the order a section carries them;
// whether the block ran below an exception.  `flags` are the block's own events (the thread's
// end, what stopped its wrong path); the unresolved branch and the raised positions are found
// here.
// PLAN 04 §3.10: "`BB_START`/`BB_STOP` when the range is partial, `BB_FLAGS`, `BB_FAULT_DEPTH =
// ctx.depth`, `BB_FAULT_INSN{k}` = the raised positions (j)"
bool stage(std::vector<Fact> &facts, const Entry &e, bool wrong_path, uint8_t flags,
           Capture capture, TraceISA isa)
{
    const Template &t = *e.tmpl;
    uint32_t block_pos = uint32_t(t.insns.size());
    size_t term = terminator_index(t);
    std::vector<uint32_t> raised;

    facts.clear();
    for (uint32_t i = e.first; i < e.last; i++) {
        const EntryInsn &ran = e.insn[i - e.first];
        size_t from = facts.size();

        stage_accesses(facts, i, *t.insns[i], ran, capture);
        if (capture.regdata) {
            stage_values(facts, i, *t.insns[i], ran, isa);
        }
        if (ran.raised) {
            raised.push_back(i);
        }
        // PLAN 03 §T9: "a cut entry whose range includes the terminator carries
        // `BRANCH_UNRESOLVED` instead"
        if (i == term && !stage_outcome(facts, e, i)) {
            flags |= CST_BB_FLAG_BRANCH_UNRESOLVED;
        }
        in_order(facts, from);
    }
    // PLAN format §j: "one per wrong-path instruction that raised or consumed a value the
    // session did not read"
    if (raised.size() > CST_FID_SLOT_COUNT) {
        raised.resize(CST_FID_SLOT_COUNT);
    }
    flags |= when(!raised.empty(), CST_BB_FLAG_SYNTHETIC_FAULT);
    size_t from = facts.size();

    facts.push_back({ block_pos, CST_FID_BB_START, wide_of(e.first) });
    facts.push_back({ block_pos, CST_FID_BB_STOP, wide_of(e.last) });
    facts.push_back({ block_pos, CST_FID_BB_FLAGS, wide_of(flags) });
    if (!wrong_path) {
        facts.push_back({ block_pos, CST_FID_BB_FAULT_DEPTH, wide_of(e.ctx.depth) });
    }
    facts.push_back({ block_pos, CST_FID_BB_N_FAULTS, wide_of(raised.size()) });
    for (size_t k = 0; k < raised.size(); k++) {
        facts.push_back({ block_pos, FID_BB_FAULT_INSNS + uint32_t(k), wide_of(raised[k]) });
    }
    in_order(facts, from);
    return !wrong_path && e.ctx.depth != 0;
}

size_t uleb_size(uint64_t value)
{
    size_t n = 1;

    for (value >>= 7; value != 0; value >>= 7) {
        n++;
    }
    return n;
}

// What a section in the making is put together in, kept for its storage from one section to
// the next: its records, and the cells it adds to those its layer holds.
struct Scratch {
    Out records;
    Cells fresh;
};

// The section of a block, written to `to`: a record for every stated field whose value is not
// the one its cell holds, and the cell then holds it.  A field the execution does not state has
// no record and keeps its cell.  A datum no cell holds yet has its record whatever its value:
// that its cell exists is how a reader tells an access with a datum of zero from one with none.
// The fields and each layer's cells ascend alike, so each layer is walked once.
// PLAN format §5.7: "A writer MUST emit a record whenever a block's value for one of these
// fields differs from that cell's current value"
// PLAN format §5: "WP records lookup the WP overlay first, fall back to the CP overlay on miss,
// then to the field's template default."
void section_of(Out &to, const Template &t, const std::vector<Fact> &facts, Layers layers,
                Scratch &scratch)
{
    Cells &top = *layers.top;
    Cells &fresh = scratch.fresh;
    Out &records = scratch.records;
    size_t at_top = 0, at_under = 0;
    uint64_t n = 0;
    uint32_t at = 0;

    records.bytes.clear();
    fresh.clear();
    for (const Fact &fact : facts) {
        uint64_t key = key_of(fact.ipos, fact.fid);
        bool again = !fresh.empty() && fresh.back().key == key;
        Wide *own = again ? &fresh.back().value
                          : holds(top, &at_top, key) ? &top[at_top].value : nullptr;
        const Wide *held = own;

        if (!held && layers.under && holds(*layers.under, &at_under, key)) {
            held = &(*layers.under)[at_under].value;
        }
        // PLAN format §5: "``CST_FID_BB_STOP`` at ``BLOCK_POS`` it is the referenced template's
        // own ``num_insns`` (§5.7)"
        Wide baseline = held ? *held
                             : wide_of(fact.fid == CST_FID_BB_STOP ? t.insns.size() : 0);

        // PLAN format §5.3: "by the absence of the ``LOAD_DATA[k]`` / ``STORE_DATA[k]`` field,
        // never by its content"
        if (same(fact.value, baseline) && (held || !is_datum(fact.fid))) {
            continue;
        }
        records.uleb(fact.ipos - at);
        records.uleb(fact.fid);
        records.swide(minus(fact.value, baseline));
        at = fact.ipos;
        n++;
        if (own) {
            *own = fact.value;
        } else {
            fresh.push_back({ key, fact.value });
        }
    }
    // the cells the section adds take their places among the layer's
    if (!fresh.empty()) {
        size_t had = top.size();

        top.insert(top.end(), fresh.begin(), fresh.end());
        std::inplace_merge(top.begin(), top.begin() + had, top.end(),
                           [](const Cell &a, const Cell &b) { return a.key < b.key; });
    }
    to.uleb(uleb_size(n) + records.bytes.size());
    to.uleb(n);
    to.raw(records.bytes);
}

// What a reader holds of a block's rows once it has read the block: the fields the execution
// states, and for every other field of those rows the value its cell keeps.  It is what an
// IFRAME tells, since an IFRAME is read with nothing held.
// PLAN format §Step6: "the values reconstructed must match the immediately-preceding ENTRY
// exactly"
std::vector<Fact> held_view(const Entry &e, const std::vector<Fact> &stated, Layers layers)
{
    uint32_t block_pos = uint32_t(e.tmpl->insns.size());
    std::vector<Fact> facts = stated;
    std::unordered_set<uint64_t> has;

    for (const Fact &fact : stated) {
        has.insert(key_of(fact.ipos, fact.fid));
    }
    for (const Cells *cells : { static_cast<const Cells *>(layers.top), layers.under }) {
        for (size_t i = 0; cells && i < cells->size(); i++) {
            const Cell &held = (*cells)[i];
            uint32_t ipos = uint32_t(held.key >> 32);
            bool of_block = (ipos >= e.first && ipos < e.last) || ipos == block_pos;

            if (of_block && has.insert(held.key).second) {
                facts.push_back({ ipos, uint32_t(held.key), held.value });
            }
        }
    }
    std::stable_sort(facts.begin(), facts.end(), [](const Fact &a, const Fact &b) {
        return a.ipos != b.ipos ? a.ipos < b.ipos : a.fid < b.fid;
    });
    return facts;
}

// ---- the profile ----

uint64_t distance(uint64_t a, uint64_t b)
{
    return a > b ? a - b : b - a;
}

// The access-pattern class of one instruction on one path, tallied access by access.
// PLAN format §6: "Convergence at level 0 (|delta_n| == |delta_{n-1}|) ⇒ REGULAR; convergence
// at any deeper level ⇒ IRREGULAR."
// PLAN format §6: "The exact heuristic is a writer-side detail, not a wire contract"
// This is the per-instruction classifier of that text; the page-keyed one it also names is
// not kept.
struct Pattern {
    static const int LEVELS = 4;            // CST_PAT_POLY_DEPTH

    uint64_t seen = 0;
    uint64_t last = 0;
    uint64_t was[LEVELS][2] = {};           // each level's two latest magnitudes, newest first
    unsigned int have[LEVELS] = {};
    uint64_t bins[CST_PAT_RANDOM + 1] = {};

    void access(uint64_t addr)
    {
        AccessPattern found = CST_PAT_REGULAR;      // the first two accesses of a stream
        uint64_t now[LEVELS] = {};
        int levels = 0;

        if (seen != 0) {
            now[levels++] = distance(addr, last);
            while (levels < LEVELS && have[levels - 1] != 0) {
                now[levels] = distance(now[levels - 1], was[levels - 1][0]);
                levels++;
            }
        }
        if (levels != 0 && have[0] != 0) {
            bool geometric = false;

            found = CST_PAT_RANDOM;
            for (int k = 0; k < levels && have[k] != 0; k++) {
                if (now[k] == was[k][0]) {
                    found = k == 0 ? CST_PAT_REGULAR : CST_PAT_IRREGULAR;
                    break;
                }
                geometric = geometric ||
                            (have[k] == 2 && (unsigned __int128)now[k] * was[k][1] ==
                                                 (unsigned __int128)was[k][0] * was[k][0]);
            }
            if (found == CST_PAT_RANDOM && geometric) {
                found = CST_PAT_IRREGULAR;
            }
        }
        for (int k = 0; k < levels; k++) {
            was[k][1] = was[k][0];
            was[k][0] = now[k];
            have[k] = std::min(have[k] + 1, 2u);
        }
        bins[found]++;
        seen++;
        last = addr;
    }

    // The class the stream spent most of its accesses in; of two as frequent, the more regular.
    AccessPattern dominant() const
    {
        AccessPattern best = CST_PAT_NONE;

        for (int c = CST_PAT_REGULAR; seen != 0 && c <= CST_PAT_RANDOM; c++) {
            if (best == CST_PAT_NONE || bins[c] > bins[best]) {
                best = AccessPattern(c);
            }
        }
        return best;
    }
};

// What the encoder sums of one instruction of a template, per path (0 correct, 1 wrong).
struct InsnSums {
    uint64_t memops[2] = {};
    uint64_t lo[2] = {};
    uint64_t hi[2] = {};
    Pattern pattern[2];
    bool data_is_address[2] = {};
};

// PLAN 04 §3.10: "per template `exec_cp/wp`, per target `taken/nottaken` from `t.targets` and
// the wrong-path outcomes it encodes, per insn `memops_*`,"
struct Sums {
    uint64_t exec_wp = 0;
    uint64_t taken_wp = 0;
    uint64_t nottaken_wp = 0;
    std::vector<InsnSums> insns;
};

} // namespace

// PLAN format §Stability: "A writer MUST emit a map entry for every numeric value that appears
// anywhere in the trace; a value with no entry is malformed."
std::string opcode_name(GenericOpcode opcode)
{
    for (const Name &row : OPCODES) {
        if (row.value == uint64_t(opcode)) {
            return row.name;
        }
    }
    return std::to_string(opcode);
}

std::string branch_type_name(Kind kind)
{
    for (const Name &row : BRANCH_TYPES) {
        if (row.value == uint64_t(branch_type(kind))) {
            return row.name;
        }
    }
    return std::to_string(kind);
}

std::string reg_name(uint8_t id)
{
    for (const RegName &reg : REG_NAMES) {
        if (reg.count == 0 ? reg.first == id : id >= reg.first && id - reg.first < reg.count) {
            return reg.count == 0 ? reg.stem : reg.stem + std::to_string(id - reg.first);
        }
    }
    return std::to_string(id);
}

struct CstEncoder::Impl {
    Writer &writer;
    const Options &options;
    TraceISA isa;
    Head head;
    // The templates handed over, in that order: the trailer names each of them.
    // PLAN format §f: "a template present in the member and absent from the trailer, or the
    // reverse, is a malformed trace"
    std::vector<const Template *> written;
    // The delta state: what a reader holds of every field once it has read what was written.
    // PLAN format §5: "Scalar delta records update persistent field state. State is keyed by
    // ``(template_id, ins_pos, field_id)``"
    Delta state;
    uint32_t prev_template = 0;
    uint32_t prev_thread = 0;
    uint32_t prev_space = 0;
    bool depth_written = false;             // a block ran below an exception: CST_FLAG_FAULT
    // The sums of the profile block, and the pages the correct path's accesses touched.
    std::unordered_map<uint32_t, Sums> sums;
    std::unordered_set<uint64_t> cp_pages;
    // The correct-path instructions of the entries written, and how many of them lie ahead of
    // the first entry written once the clock had crossed the warmup's end.
    // PLAN format §Step2: "counted as the sum of each correct-path BODY_TAG_ENTRY's executed
    // range width"
    uint64_t insns = 0;
    bool warm = false;
    uint64_t warmup_end = std::numeric_limits<uint64_t>::max();
    // Whether the device hook is active, and the requests whose start the segment holds, each by
    // the emulator's name for it under the id it has in the segment.
    // PLAN format §4.1b: "compact monotonic id, per segment (from 1)"
    bool devio = false;
    std::unordered_map<uint64_t, uint64_t> requests{};
    uint64_t next_request = 1;
    // What a block states, the section in the making, the chain's sections and the record of
    // an entry: each is put together in the storage the one before it left.
    // PLAN 04 §0.4: "Hot-path allocation only from per-vCPU arenas."
    std::vector<Fact> facts{};
    Scratch scratch{};
    Out chain{};
    Out record{};

    Capture capture(bool wrong_path) const
    {
        return Capture{ wrong_path ? options.wp_memdata : options.memdata,
                        wrong_path ? options.wp_regdata : options.regdata, options.physaddr };
    }

    // PLAN format §6: "set when a loaded/stored value's 4 KiB page is one that a real
    // CORRECT-PATH mem-op touched"
    void sum(const Entry &e, bool wrong_path)
    {
        Sums &of = sums[e.tmpl->id];

        of.insns.resize(e.tmpl->insns.size());
        for (uint32_t i = e.first; i < e.last; i++) {
            InsnSums &s = of.insns[i];

            for (const Access &a : e.insn[i - e.first].accesses) {
                uint64_t datum = 0;

                s.lo[wrong_path] = s.memops[wrong_path] ? std::min(s.lo[wrong_path], a.addr)
                                                        : a.addr;
                s.hi[wrong_path] = s.memops[wrong_path] ? std::max(s.hi[wrong_path], a.addr)
                                                        : a.addr;
                s.memops[wrong_path]++;
                s.pattern[wrong_path].access(a.addr);
                std::memcpy(&datum, a.value, std::min<size_t>(a.value_len, sizeof(datum)));
                if (a.value_len != 0 && cp_pages.count(datum >> 12) != 0) {
                    s.data_is_address[wrong_path] = true;
                }
                if (!wrong_path) {
                    cp_pages.insert(a.addr >> 12);
                }
            }
        }
        if (wrong_path) {
            of.exec_wp++;
            of.taken_wp += e.outcome && e.outcome->taken;
            of.nottaken_wp += e.outcome && !e.outcome->taken;
        }
    }

    // The section of a block against the state a reader holds, which then holds the block,
    // written to `to`.  With `absolute`, the section of an IFRAME instead: the block told whole
    // against nothing held, which is what it states and, for every field it does not, what the
    // reader holds of it once it has read the block.  The reader's state is brought there by the
    // block's own section, of which nothing is written: it says what the reader has read.
    // PLAN format §4.5: "Inside, every field-delta record is encoded against ``template_default``
    // rather than against the persistent overlay state"
    void block(Out &to, const Entry &e, bool wrong_path, uint8_t flags, Layers layers,
               const Layers *absolute)
    {
        bool below = stage(facts, e, wrong_path, flags, capture(wrong_path), isa);
        Out read;

        depth_written = depth_written || below;
        section_of(absolute ? read : to, *e.tmpl, facts, layers, scratch);
        if (absolute) {
            section_of(to, *e.tmpl, held_view(e, facts, layers), *absolute, scratch);
        }
    }

    // The two sections of an entry: its own block, then its wrong path over a layer that holds
    // nothing when the chain begins.  An IFRAME reads the entry again, against `fresh`, a state
    // that holds nothing: the state it leaves is the state the entry left.
    // PLAN format §4.2: "The entry has exactly two payload members after the template delta, and
    // one of them is conditional."
    // PLAN 03 §T9: "`fetch_faulted` is `WP_FIRST_TARGET_UNAVAIL` on the entry when `blocks` is
    // empty, else `TRANSLATION_UNAVAIL` on the last block"
    void sections(Out &out, const Entry &e, Delta *fresh)
    {
        static const std::pmr::vector<Entry> none;
        const std::pmr::vector<Entry> &blocks = e.wrong_path ? e.wrong_path->blocks : none;
        bool faulted = e.wrong_path && e.wrong_path->fetch_faulted;
        uint8_t flags = when(e.thread_end, CST_BB_FLAG_THREAD_END) |
                        when(faulted && blocks.empty(), CST_BB_FLAG_WP_FIRST_TARGET_UNAVAIL);
        uint32_t prev = e.tmpl->id;
        Layers whole{};

        if (fresh) {
            whole = fresh->correct(e.tmpl->id);
        }
        block(out, e, false, flags, state.correct(e.tmpl->id), fresh ? &whole : nullptr);
        if (!options.wp) {
            return;
        }
        // PLAN format §4.3: "Template IDs are delta-coded within the chain."
        // The first is taken from the entry's own template.
        state.begin_chain();
        chain.bytes.clear();
        chain.uleb(blocks.size());
        for (const Entry &b : blocks) {
            bool last = &b == &blocks.back();

            if (fresh) {
                whole = fresh->wrong(b.tmpl->id);
            }
            chain.sleb(int64_t(b.tmpl->id) - int64_t(prev));
            prev = b.tmpl->id;
            block(chain, b, true, when(faulted && last, CST_BB_FLAG_TRANSLATION_UNAVAIL),
                  state.wrong(b.tmpl->id), fresh ? &whole : nullptr);
        }
        out.section(chain);
    }

    // PLAN format §f: "num_templates ULEB equals the member's payload count"
    // PLAN 03 §T9: "`target_pc[]` in first-seen order; profile `taken_cp[k] = count`,
    // `nottaken_cp[k] = runs − count`, `exec_cp = runs`"
    // PLAN format §6: "aggregate is attributed to target[0] (no per-target WP"
    void trailer(Out &out) const
    {
        static const Sums none{};

        out.uleb(written.size());
        for (const Template *t : written) {
            auto found = sums.find(t->id);
            const Sums &of = found == sums.end() ? none : found->second;

            out.uleb(t->id);
            out.uleb(t->targets.size());
            for (const auto &target : t->targets) {
                out.uleb(target.first);
            }
            out.uleb(t->runs);
            out.uleb(of.exec_wp);
            for (size_t k = 0; k < t->targets.size(); k++) {
                uint64_t count = t->targets[k].second;

                out.uleb(count);
                out.uleb(t->runs > count ? t->runs - count : 0);
                out.uleb(k == 0 ? of.taken_wp : 0);
                out.uleb(k == 0 ? of.nottaken_wp : 0);
            }
            // PLAN 03 §T2: "so dropping content afterwards loses nothing on the wire"
            for (size_t i = 0; i < t->size(); i++) {
                static const InsnSums idle{};
                const InsnSums &s = i < of.insns.size() ? of.insns[i] : idle;

                out.uleb(s.memops[0]);
                out.uleb(s.memops[1]);
                out.u8(uint8_t(s.pattern[0].dominant() | s.pattern[1].dominant() << 2 |
                               when(s.data_is_address[0], CST_PROFILE_ADDR_CP) |
                               when(s.data_is_address[1], CST_PROFILE_ADDR_WP)));
                // PLAN format §6: "lo_addr_cp ULEB lowest effective addr touched (CP)"
                for (int path = 0; path < 2; path++) {
                    if (s.memops[path] != 0) {
                        out.uleb(s.lo[path]);
                        out.uleb(s.hi[path] - s.lo[path]);
                    }
                }
            }
        }
    }
};

// The body and the templates members open on their magics; the records and the templates
// follow as they are handed over.
// PLAN 04 §3.10: "Each member is handed to the writer as a stream."
// PLAN format §Step5: "The body member is bracketed by two ``CST_MAGIC`` markers; the"
// PLAN format §4.1b: "tag names appear in the map only when the disk-I/O hook is active (the"
CstEncoder::CstEncoder(Writer &writer, const Options &options, const std::string &target_name,
                       bool devio)
    : impl_(new Impl{ writer, options, isa_of(target_name), Head(), {}, {}, 0, 0, 0, false, {},
                      {} })
{
    impl_->devio = devio;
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
    // PLAN format §3: "On a user-mode simpoint segment it is the warmup the segment actually
    // holds"
    head.warmup_insns = window.warmup;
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
    impl_->writer.write(Member::TEMPLATES, framed.bytes);
    impl_->written.push_back(&t);
}

// The templates member closes on its magic, and the header member is written whole.  Every
// trace carries the profile block; the fault bit says a block was written below an exception.
// PLAN format §Step2: "2.7 simpoint_weight : f64_le ; raw little-endian IEEE-754"
// PLAN format §2: "The MEM_DATA / REG_DATA / PHYSADDR / FAULT bits are advisory hints about
// field families"
void CstEncoder::finish()
{
    const Head &head = impl_->head;
    uint64_t weight_bits = 0;
    Out out;

    impl_->writer.write(Member::TEMPLATES, magic());
    std::memcpy(&weight_bits, &head.weight, sizeof(weight_bits));
    out.fixed(CST_MAGIC, 4);
    out.u8(impl_->isa);
    out.u8(header_flags(impl_->options) | CST_FLAG_PROFILE |
           when(impl_->depth_written, CST_FLAG_FAULT));
    out.uleb(head.start_insn);
    // A warmup is a SimPoint region's, recorded with its schedule; no other window holds one.
    // PLAN format §3: "it is zero outside simpoint mode and on simpoint runs with no warmup
    // configured"
    out.uleb(head.warmup_insns);
    out.uleb(head.total_target_insns);
    out.fixed(weight_bits, 8);
    out.str(head.command);
    out.str(head.datetime);
    out.str(head.comment);
    out.str(head.target_name);
    out.section(maps_section(impl_->devio, impl_->options.physaddr));
    // PLAN format §Step2: "0 = the boundary sits before the first entry: no warmup applies to
    // the segment"
    // PLAN format §Step2: "Sentinel ULEB-encoded `UINT64_MAX` = no boundary was placed in this
    // segment, and every record in it is warmup."
    out.uleb(head.warmup_insns != 0 ? impl_->warmup_end : 0);
    impl_->trailer(out);
    impl_->writer.write(Member::HEADER, out.bytes);
}

// PLAN format §4.2: "``previous_entry_template`` starts at 0 and updates after each CP entry."
// PLAN 04 §3.10: "one table per field id for the correct path, one overlay for the wrong path,
// lookup `wp → cp → default`, the overlay cleared per chain"
void CstEncoder::entry(const Entry &e)
{
    Impl &s = *impl_;
    Out &out = s.record;

    out.bytes.clear();
    out.u8(BODY_TAG_ENTRY);
    out.sleb(int64_t(e.tmpl->id) - int64_t(s.prev_template));
    s.prev_template = e.tmpl->id;
    // PLAN format §Step2: "the index is placed at the first correct-path entry emitted at or
    // after it"
    if (s.warm) {
        s.warmup_end = s.insns;
        s.warm = false;
    }
    s.insns += e.last - e.first;
    s.sections(out, e, nullptr);
    s.sum(e, false);
    for (size_t k = 0; e.wrong_path && k < e.wrong_path->blocks.size(); k++) {
        s.sum(e.wrong_path->blocks[k], true);
    }
    s.writer.write(Member::BODY, out.bytes);
}

// PLAN 04 §3.10: "an `IFRAME` re-encodes against fresh scratch tables and advances nothing
// (format §4.5)"
// PLAN format §4.5: "Inside, every field-delta record is encoded against ``template_default``
// rather than against the persistent overlay state"
void CstEncoder::iframe(const Entry &e)
{
    Impl &s = *impl_;
    Out &out = s.record;
    Delta fresh;

    fresh.begin_chain();
    out.bytes.clear();
    out.u8(BODY_TAG_IFRAME);
    s.sections(out, e, &fresh);
    s.writer.write(Member::BODY, out.bytes);
}

// PLAN format §4.1: "``previous_thread_id`` starts at 0. A decoder updates the current thread"
void CstEncoder::thread_switch(const Thread &thread)
{
    Out out;

    out.u8(BODY_TAG_THREAD_SWITCH);
    out.sleb(int64_t(thread.id) - int64_t(impl_->prev_thread));
    impl_->prev_thread = thread.id;
    impl_->writer.write(Member::BODY, out.bytes);
}

// PLAN format §k: "``space_index_delta`` SLEB, then on the index's first sighting ``root`` u64
// LE"
void CstEncoder::space_switch(uint32_t space, std::optional<uint64_t> root)
{
    Out out;

    out.u8(BODY_TAG_SPACE_SWITCH);
    out.sleb(int64_t(space) - int64_t(impl_->prev_space));
    impl_->prev_space = space;
    if (root) {
        out.fixed(*root, 8);
        out.fixed(0, 8);
    }
    impl_->writer.write(Member::BODY, out.bytes);
}

// PLAN format §Step6: "Each `bytes[width]` payload is little-endian (the producer normalises
// from target byte order before write)"
// A register with no value is not in the record.
void CstEncoder::regfile(const Thread &thread, const RegFile &regs)
{
    Out out;
    Out rows;
    uint64_t n = 0;

    for (const RegValue &r : regs) {
        if (r.value.len == 0) {
            continue;
        }
        rows.u8(r.reg.id);
        rows.u8(r.value.len);
        rows.bytes.insert(rows.bytes.end(), r.value.bytes, r.value.bytes + r.value.len);
        n++;
    }
    out.u8(BODY_TAG_REGFILE);
    out.uleb(thread.id);
    out.uleb(n);
    out.raw(rows.bytes);
    impl_->writer.write(Member::BODY, out.bytes);
}

// PLAN format §i: "owner is never guessed.  The record layout of §4.1b is unchanged"
void CstEncoder::devio_start(const DevioRequest &req, const Thread *owner)
{
    Out out;

    out.u8(BODY_TAG_DEVIO_START);
    out.uleb(impl_->requests[req.id] = impl_->next_request++);
    out.u8(req.dir);
    out.uleb(req.bytes);
    out.uleb(req.block);
    out.u8(owner ? 1 : 0);
    if (owner) {
        out.uleb(owner->id);
        out.uleb(owner->space);
    }
    impl_->writer.write(Member::BODY, out.bytes);
}

// A request that started before the segment opened has no start in it, and no completion.
// PLAN format §4.1b: "a ``DEVIO_STOP`` never precedes its ``DEVIO_START`` on the wire."
void CstEncoder::devio_stop(uint64_t id)
{
    auto request = impl_->requests.find(id);
    Out out;

    if (request == impl_->requests.end()) {
        return;
    }
    out.u8(BODY_TAG_DEVIO_STOP);
    out.uleb(request->second);
    impl_->requests.erase(request);
    impl_->writer.write(Member::BODY, out.bytes);
}

// The mappings member, whole.  Rows that touch, with the same permissions and frames that run
// on, are one leaf.
// PLAN format §h: "A leaf is a run of pages with equal permissions and, where known,
// contiguous physical frames."
// PLAN format §h: "first page of this leaf minus the end page of the previous leaf (0 for
// the first)"
void CstEncoder::mappings(const Mappings &list)
{
    const unsigned int shift = 12;
    std::vector<Mapping> leaves;
    uint64_t end = 0;
    Out out;

    for (Mapping m : list) {
        m.vaddr >>= shift;
        m.size >>= shift;
        if (m.ppage) {
            m.ppage = *m.ppage >> shift;
        }
        if (!leaves.empty()) {
            Mapping &prev = leaves.back();

            if (prev.vaddr + prev.size == m.vaddr && prev.perms == m.perms &&
                prev.ppage.has_value() == m.ppage.has_value() &&
                (!m.ppage || *prev.ppage + prev.size == *m.ppage)) {
                prev.size += m.size;
                continue;
            }
        }
        leaves.push_back(m);
    }
    out.fixed(CST_MAGIC, 4);
    out.u8(shift);
    out.uleb(leaves.size());
    for (const Mapping &leaf : leaves) {
        out.uleb(leaf.vaddr - end);
        out.uleb(leaf.size);
        out.u8(uint8_t(leaf.perms));
        out.u8(leaf.ppage ? 1 : 0);
        if (leaf.ppage) {
            out.uleb(*leaf.ppage);
        }
        end = leaf.vaddr + leaf.size;
    }
    out.fixed(CST_MAGIC, 4);
    impl_->writer.write(Member::MAPPINGS, out.bytes);
}

// PLAN 04 §3.10: "`warmup_end_trace_insn_idx` counted by the encoder as the correct-path
// instruction count emitted before the clock crossed `warmup_insns`."
void CstEncoder::warmup_over()
{
    impl_->warm = true;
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
    impl_->writer.write(Member::BODY, out.bytes);
}

} // namespace champsim_tracer
