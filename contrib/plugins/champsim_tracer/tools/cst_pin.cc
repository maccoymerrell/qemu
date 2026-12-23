/*
 * ChampSim Tracer: the PIN tool of the comparison harness
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * PIN runs an x86-64 program on the processor itself; this tool writes what each instruction
 * it executed did, a line an execution, for cst_compare.py --against pin to read beside a
 * trace of the same program.
 * PLAN validation §1: "correct path: the retired instruction stream, memory addresses and
 * sizes, register values after each instruction, branch outcomes"
 *
 * It is no part of the tracer and nothing in this tree builds it.  Its user does, with the
 * PIN kit, from a copy of this file named cst_pin.cpp beside a copy of the makefiles of the
 * kit's source/tools/MyPinTool whose TOOL_ROOTS names cst_pin:
 *
 *   make PIN_ROOT=<kit> obj-intel64/cst_pin.so
 *   setarch -R <kit>/pin -t obj-intel64/cst_pin.so -o run.pin -- ./program
 *
 * PLAN validation §4: "All run under Slurm as CLAUDE.md requires, after the trace exists, and
 * none is reachable from the plugin, the emulator or the build."
 *
 * A line:
 *   t=<thread> pc=<hex> b=<the instruction's bytes> i=<XED's name of it>
 *   g<n>=<hex>          general register n (the architecture's number) after the instruction
 *   v<n>=<hex>          vector register n, its low 256 bits, after it
 *   f=<hex>/<mask>      RFLAGS after it, and the status flags it wrote a defined value to
 *   df=<bit>            the direction flag after it, where it writes the flag
 *   m=<hex>             MXCSR after it, where it writes the register
 *   x                   it writes a register this tool does not state (x87, a mask, a segment)
 *   a                   it accesses memory this tool does not state (a gather, a scatter)
 *   l=<address>/<size>  a read of memory, as PIN has the operand
 *   s=<address>/<size>[=<hex>]   a write of memory and the datum it left, up to 64 bytes
 *   n=<hex>             the PC that executed next in the thread
 * Sizes are decimal.  A repeated string instruction has a line an iteration, and one line
 * with no access where its count is zero, as PIN presents it.  What an instruction left is
 * read when the thread's next instruction is about to execute: its registers from the
 * context, its stores from memory.  The last instruction of a thread has no next: its line
 * states its reads and nothing it left.
 */

#include <cstdio>
#include <cstring>

#include "pin.H"

static KNOB<std::string> knob_out(KNOB_MODE_WRITEONCE, "pintool", "o", "cst_pin.out",
                                  "the file the lines are written to");

enum { MAX_MEMOPS = 4, MAX_REGS = 16, MAX_DATUM = 64, MAX_THREADS = 64 };

/* The status flags, in RFLAGS: CF PF AF ZF SF OF. */
static const ADDRINT STATUS_FLAGS = 0x8d5;
static const ADDRINT DIRECTION_FLAG = 0x400;

/* What does not change between executions of an instruction. */
struct Static {
    ADDRINT pc;
    UINT32 size;
    UINT8 bytes[16];
    char name[32];
    INT32 gprs[MAX_REGS];           /* the general registers it writes, by number */
    UINT32 n_gprs;
    INT32 vecs[MAX_REGS];
    UINT32 n_vecs;
    bool flags;                     /* it writes status flags, or leaves some undefined */
    ADDRINT defined;                /* the status flags it writes a defined value to */
    bool direction;
    bool mxcsr;
    bool other;                     /* a register this tool does not state */
    bool repeated;
    bool unstated;                  /* memory this tool does not state */
    UINT32 n_memops;
    UINT32 memop_size[MAX_MEMOPS];
    bool memop_read[MAX_MEMOPS];
    bool memop_written[MAX_MEMOPS];
};

/* An instruction that has executed and whose line is not written yet. */
struct Pending {
    const Static *insn;
    bool executing;
    ADDRINT ea[MAX_MEMOPS];
};

static FILE *out;
static PIN_LOCK out_lock;
static Pending pending[MAX_THREADS];

/* The general registers by the architecture's number.  (The kit's signal header has names
 * of its own for them, so PIN's are written whole.) */
static const REG GPRS[16] = {
    LEVEL_BASE::REG_RAX, LEVEL_BASE::REG_RCX, LEVEL_BASE::REG_RDX, LEVEL_BASE::REG_RBX,
    LEVEL_BASE::REG_RSP, LEVEL_BASE::REG_RBP, LEVEL_BASE::REG_RSI, LEVEL_BASE::REG_RDI,
    LEVEL_BASE::REG_R8, LEVEL_BASE::REG_R9, LEVEL_BASE::REG_R10, LEVEL_BASE::REG_R11,
    LEVEL_BASE::REG_R12, LEVEL_BASE::REG_R13, LEVEL_BASE::REG_R14, LEVEL_BASE::REG_R15,
};

/* The architecture's number of a general register; -1 for any other register.
 * PLAN 02 §1.1: "A narrow write (`AL`, a `W` register, one lane) is the same register as
 * the wide one" */
static INT32 gpr_number(REG reg)
{
    REG full = REG_FullRegName(reg);
    for (INT32 n = 0; n < 16; n++) {
        if (GPRS[n] == full) {
            return n;
        }
    }
    return -1;
}

/* The number of one of the sixteen vector registers, by either of its names; -1 for any
 * other register. */
static INT32 vec_number(REG reg)
{
    INT32 n = REG_is_xmm(reg) ? reg - REG_XMM_BASE : REG_is_ymm(reg) ? reg - REG_YMM_BASE : -1;
    return n < 16 ? n : -1;
}

static void print_wide(const UINT8 *bytes, UINT32 size)
{
    /* little-endian bytes as one number, without its leading zeroes */
    UINT32 top = size;
    while (top > 1 && bytes[top - 1] == 0) {
        top--;
    }
    fprintf(out, "%x", bytes[top - 1]);
    for (UINT32 k = top - 1; k > 0; k--) {
        fprintf(out, "%02x", bytes[k - 1]);
    }
}

/* PLAN 02a §2: "**Each destination's value after the instruction**, available at the
 * instruction's completion and not later" */
static void print_registers(const Static *s, const CONTEXT *ctxt)
{
    for (UINT32 k = 0; k < s->n_gprs; k++) {
        fprintf(out, " g%d=%lx", s->gprs[k],
                (unsigned long)PIN_GetContextReg(ctxt, GPRS[s->gprs[k]]));
    }
    for (UINT32 k = 0; k < s->n_vecs; k++) {
        UINT8 value[64] = { 0 };
        PIN_GetContextRegval(ctxt, (REG)(REG_YMM_BASE + s->vecs[k]), value);
        fprintf(out, " v%d=", s->vecs[k]);
        print_wide(value, 32);
    }
    ADDRINT rflags = PIN_GetContextReg(ctxt, REG_RFLAGS);
    if (s->flags) {
        fprintf(out, " f=%lx/%lx", (unsigned long)rflags, (unsigned long)s->defined);
    }
    if (s->direction) {
        fprintf(out, " df=%d", (rflags & DIRECTION_FLAG) != 0);
    }
    if (s->mxcsr) {
        fprintf(out, " m=%lx", (unsigned long)PIN_GetContextReg(ctxt, REG_MXCSR));
    }
}

/* PLAN 02 §1.2: "One access per architectural access, with its true address and size" */
static void print_memory(const Pending *p, bool left)
{
    const Static *s = p->insn;
    for (UINT32 k = 0; k < s->n_memops && p->executing; k++) {
        if (s->memop_read[k]) {
            fprintf(out, " l=%lx/%u", (unsigned long)p->ea[k], s->memop_size[k]);
        }
    }
    for (UINT32 k = 0; k < s->n_memops && p->executing && left; k++) {
        UINT8 datum[MAX_DATUM];
        UINT32 size = s->memop_size[k];
        if (!s->memop_written[k]) {
            continue;
        }
        fprintf(out, " s=%lx/%u", (unsigned long)p->ea[k], size);
        if (size <= MAX_DATUM && PIN_SafeCopy(datum, (const VOID *)p->ea[k], size) == size) {
            fprintf(out, "=");
            print_wide(datum, size);
        }
    }
}

/* The line of a thread's pending instruction.  `ctxt` is the thread as the instruction left
 * it and `next` the PC about to execute; without them the instruction was the thread's last. */
static void flush(THREADID tid, const CONTEXT *ctxt, ADDRINT next)
{
    Pending *p = &pending[tid];
    const Static *s = p->insn;
    if (!s) {
        return;
    }
    PIN_GetLock(&out_lock, tid + 1);
    fprintf(out, "t=%u pc=%lx b=", tid, (unsigned long)s->pc);
    for (UINT32 k = 0; k < s->size; k++) {
        fprintf(out, "%02x", s->bytes[k]);
    }
    fprintf(out, " i=%s", s->name);
    if (ctxt) {
        print_registers(s, ctxt);
    }
    fprintf(out, "%s%s", s->other ? " x" : "", s->unstated ? " a" : "");
    print_memory(p, ctxt != NULL);
    if (ctxt) {
        fprintf(out, " n=%lx", (unsigned long)next);
    }
    fprintf(out, "\n");
    PIN_ReleaseLock(&out_lock);
    p->insn = NULL;
}

/* PLAN 02 §1.4: "A zero count is one entry with no access." */
static VOID before(THREADID tid, const CONTEXT *ctxt, const Static *insn, BOOL executing,
                   ADDRINT ea0, ADDRINT ea1, ADDRINT ea2, ADDRINT ea3)
{
    if (tid >= MAX_THREADS) {
        fprintf(stderr, "cst_pin: thread %u is past the %d this tool keeps\n", tid, MAX_THREADS);
        PIN_ExitProcess(1);
    }
    Pending *p = &pending[tid];
    flush(tid, ctxt, insn->pc);
    p->insn = insn;
    /* PIN predicates a repeated instruction on its count and a conditional move on its
     * condition; the move reads its operand whether its condition holds or not */
    p->executing = executing || !insn->repeated;
    p->ea[0] = ea0;
    p->ea[1] = ea1;
    p->ea[2] = ea2;
    p->ea[3] = ea3;
}

/* The registers PIN has the instruction write.  The flags are read from XED and the PC is
 * where control went.  Two instructions write registers PIN's list does not have: a system
 * call's result is in rax, and VZEROUPPER and VZEROALL write all sixteen vector registers.
 * PLAN 02 §3.2: "the registers it changed (the return value and whatever else it wrote) are
 * recorded as the syscall's destinations" */
static void registers_of(INS ins, Static *s)
{
    for (UINT32 k = 0; k < INS_MaxNumWRegs(ins); k++) {
        REG reg = INS_RegW(ins, k);
        INT32 gpr = gpr_number(reg);
        INT32 vec = vec_number(reg);
        if (gpr >= 0 && s->n_gprs < MAX_REGS) {
            s->gprs[s->n_gprs++] = gpr;
        } else if (vec >= 0 && s->n_vecs < MAX_REGS) {
            s->vecs[s->n_vecs++] = vec;
        } else if (reg == REG_MXCSR) {
            s->mxcsr = true;
        } else if (reg != REG_RFLAGS && reg != LEVEL_BASE::REG_RIP) {
            s->other = true;
        }
    }
    if (INS_IsSyscall(ins) && s->n_gprs < MAX_REGS) {
        s->gprs[s->n_gprs++] = 0;
    }
    if (INS_Opcode(ins) == XED_ICLASS_VZEROUPPER || INS_Opcode(ins) == XED_ICLASS_VZEROALL) {
        for (s->n_vecs = 0; s->n_vecs < 16; s->n_vecs++) {
            s->vecs[s->n_vecs] = s->n_vecs;
        }
    }
}

/* A flag the instruction leaves undefined has the value the processor liked, and one it does
 * not write the value it had: neither is of this instruction. */
static void flags_of(INS ins, Static *s)
{
    xed_decoded_inst_t *xedd = INS_XedDec(ins);
    if (!xed_decoded_inst_uses_rflags(xedd)) {
        return;
    }
    const xed_simple_flag_t *info = xed_decoded_inst_get_rflags_info(xedd);
    ADDRINT written = xed_simple_flag_get_written_flag_set(info)->flat;
    ADDRINT undefined = xed_simple_flag_get_undefined_flag_set(info)->flat;
    s->flags = ((written | undefined) & STATUS_FLAGS) != 0;
    s->defined = written & ~undefined & STATUS_FLAGS;
    s->direction = (written & DIRECTION_FLAG) != 0;
}

/* The memory operands PIN has for the instruction.  One that is no single block (a gather,
 * a scatter) has no address PIN hands an analysis routine, and is left unstated. */
static void memory_of(INS ins, Static *s, IARGLIST eas)
{
    s->unstated = !INS_IsStandardMemop(ins) || INS_MemoryOperandCount(ins) > MAX_MEMOPS;
    s->n_memops = s->unstated ? 0 : INS_MemoryOperandCount(ins);
    for (UINT32 k = 0; k < MAX_MEMOPS; k++) {
        if (k < s->n_memops) {
            s->memop_size[k] = INS_MemoryOperandSize(ins, k);
            s->memop_read[k] = INS_MemoryOperandIsRead(ins, k);
            s->memop_written[k] = INS_MemoryOperandIsWritten(ins, k);
            IARGLIST_AddArguments(eas, IARG_MEMORYOP_EA, k, IARG_END);
        } else {
            IARGLIST_AddArguments(eas, IARG_ADDRINT, (ADDRINT)0, IARG_END);
        }
    }
}

/* PLAN validation §3: "PIN, Spike and gem5 need their own setup (a reader per source's trace
 * format, the same binary and inputs, the pins of 01 §3.9)" */
static VOID instruction(INS ins, VOID *)
{
    Static *s = new Static();
    s->pc = INS_Address(ins);
    s->size = INS_Size(ins) <= sizeof(s->bytes) ? INS_Size(ins) : sizeof(s->bytes);
    PIN_SafeCopy(s->bytes, (const VOID *)s->pc, s->size);
    strncpy(s->name, INS_Mnemonic(ins).c_str(), sizeof(s->name) - 1);
    s->repeated = INS_HasRealRep(ins);
    registers_of(ins, s);
    flags_of(ins, s);
    IARGLIST eas = IARGLIST_Alloc();
    memory_of(ins, s, eas);
    INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)before, IARG_THREAD_ID, IARG_CONST_CONTEXT,
                   IARG_PTR, s, IARG_EXECUTING, IARG_IARGLIST, eas, IARG_END);
    IARGLIST_Free(eas);
}

static VOID thread_fini(THREADID tid, const CONTEXT *, INT32, VOID *)
{
    if (tid < MAX_THREADS) {
        flush(tid, NULL, 0);
    }
}

static VOID fini(INT32, VOID *)
{
    for (THREADID tid = 0; tid < MAX_THREADS; tid++) {
        flush(tid, NULL, 0);
    }
    fclose(out);
}

int main(int argc, char *argv[])
{
    if (PIN_Init(argc, argv)) {
        fprintf(stderr, "cst_pin: %s\n", KNOB_BASE::StringKnobSummary().c_str());
        return 1;
    }
    out = fopen(knob_out.Value().c_str(), "w");
    if (!out) {
        fprintf(stderr, "cst_pin: cannot write %s\n", knob_out.Value().c_str());
        return 1;
    }
    PIN_InitLock(&out_lock);
    INS_AddInstrumentFunction(instruction, NULL);
    PIN_AddThreadFiniFunction(thread_fini, NULL);
    PIN_AddFiniFunction(fini, NULL);
    PIN_StartProgram();
    return 0;
}
