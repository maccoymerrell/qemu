/*
 * PLAN 04 §4.2: "**`cst_attach`** (new): writes the marker sequence into a program at its entry."
 *
 * ChampSim Tracer tools: cst_attach
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// cst_attach runs a program that has no START marker so that a marker window opens at its entry.
// It runs inside the guest and is a program of the guest's own architecture: build it with the
// guest's compiler, static, and put it in the guest's root.
//
//   aarch64-linux-gnu-g++ -std=c++17 -O2 -static tools/cst_attach.cc -o cst_attach
//
// The program is started under ptrace and stops where execve has mapped it, ahead of its first
// instruction.  The marker cannot stay in place of the entry's own instructions, which the
// program still has to run, and it cannot be taken away once it has run: the tracer reads the
// marker's bytes at the latched address for as long as the program lives.
// PLAN 02 §5.1: "The traced program is whatever maps the marker's bytes at the latched virtual
// address"
// So the program is given one page of its own that holds the marker and a jump to the entry, and
// is released at the marker.  Nothing of the program's memory is changed when it is released,
// and of its registers only the one the marker loads, which no target's ABI gives a value at a
// program's entry.
// PLAN 02 §8.4: "`cst_attach` writes the marker into a program that has none, at its entry point
// once `exec` has mapped it, and refuses a guest it does not cover rather than mis-inject."

#include <cstdio>

// The guests covered: Linux on the four targets.  A build for anything else is a program that
// refuses to run.
// PLAN 02 §0: "the ISA, one of the four targets: x86-64, AArch64, RV64 and 32-bit little-endian
// MIPS."
#if defined(__linux__) && \
    ((defined(__x86_64__) && defined(__LP64__)) || \
     (defined(__aarch64__) && defined(__AARCH64EL__) && defined(__LP64__)) || \
     (defined(__riscv) && __riscv_xlen == 64) || \
     (defined(__mips__) && defined(__MIPSEL__) && _MIPS_SIM == _ABIO32 && __mips_isa_rev < 6))

#include <array>
#include <cerrno>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include <elf.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../champsim_tracer_marker.h"

namespace {

// Exit statuses of the tool's own; any other is the program's, as a shell reports it.
constexpr int REFUSED = 125;
constexpr int NOT_RUN = 127;

// The registers of a stopped program, as the kernel's NT_PRSTATUS set lays them out.  There is
// room for more than any covered target has, so that a set of another size is seen to be one.
using Regs = std::array<unsigned long, 64>;

// Where a target's NT_PRSTATUS set holds what is used here, by index, and its system-call
// instruction.
struct Isa {
    const char *name;           // as QEMU names the target
    size_t count;               // registers in the set
    size_t pc;
    size_t number;              // the system call's number
    size_t args[6];             // its arguments; a target passes those beyond `passed` in memory
    size_t passed;
    size_t result;
    unsigned long aligned;      // what every instruction's address is a multiple of
    uint32_t syscall;           // the instruction, as its bytes lie in memory
};

#if defined(__x86_64__)
constexpr Isa ISA = { "x86_64", 27, 16, 10, { 14, 13, 12, 7, 9, 8 }, 6, 10, 1, 0x050f };
#elif defined(__aarch64__)
constexpr Isa ISA = { "aarch64", 34, 32, 8, { 0, 1, 2, 3, 4, 5 }, 6, 0, 4, 0xd4000001 };
#elif defined(__riscv)
constexpr Isa ISA = { "riscv64", 32, 0, 17, { 10, 11, 12, 13, 14, 15 }, 6, 10, 2, 0x00000073 };
#else
// $0 is the set's seventh word.  The fifth and sixth arguments are at 16 and 20 bytes from $sp.
constexpr size_t GPR = 6;
constexpr Isa ISA = { "mipsel", 45, 40, GPR + 2, { GPR + 4, GPR + 5, GPR + 6, GPR + 7 }, 4,
                      GPR + 2, 4, 0x0000000c };
constexpr size_t STACK = GPR + 29;
constexpr size_t FAILED = GPR + 7;      // $a3: the result is an error
#endif

// The program's page: the entry's address, the marker, the jump to the entry.
constexpr size_t MARKER_AT = 8;
constexpr size_t PAGE_USED = 64;
using Bytes = std::array<uint8_t, PAGE_USED>;

// PLAN 04 §0.4: "Every refusal (install, START) goes through one function that prints the cause
// and exits non-zero."
// The program is killed with the tool that traces it, so one that is refused never runs.
[[noreturn]] void refuse(const char *format, ...)
{
    va_list args;

    va_start(args, format);
    std::fputs("cst_attach: refused: ", stderr);
    std::vfprintf(stderr, format, args);
    std::fputc('\n', stderr);
    va_end(args);
    std::exit(REFUSED);
}

// Wait until the program stops for `want`.  A signal that arrives first is the program's: it is
// resumed with it, by `resume`.
void await_stop(pid_t pid, int want, __ptrace_request resume)
{
    int status = 0;

    while (waitpid(pid, &status, 0) == pid && WIFSTOPPED(status)) {
        if (WSTOPSIG(status) == want) {
            return;
        }
        ptrace(resume, pid, nullptr, static_cast<long>(WSTOPSIG(status)));
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == NOT_RUN) {
        std::exit(NOT_RUN);             // execvp failed, and the child has said why
    }
    refuse("the program ended before its first instruction");
}

// PLAN 02 §8.4: "and refuses a guest it does not cover rather than mis-inject"
// A kernel can run programs of another instruction set than the tool's (32-bit ones, mostly),
// whose registers it lays out in a set of another size.
Regs read_registers(pid_t pid)
{
    Regs regs = {};
    iovec set = { regs.data(), sizeof(regs) };

    if (ptrace(PTRACE_GETREGSET, pid, NT_PRSTATUS, &set) != 0) {
        refuse("the program's registers cannot be read: %s", std::strerror(errno));
    }
    if (set.iov_len != ISA.count * sizeof(regs[0])) {
        refuse("the program is not a %s program", ISA.name);
    }
    return regs;
}

void write_registers(pid_t pid, Regs regs)
{
    iovec set = { regs.data(), ISA.count * sizeof(regs[0]) };

    if (ptrace(PTRACE_SETREGSET, pid, NT_PRSTATUS, &set) != 0) {
        refuse("the program's registers cannot be written: %s", std::strerror(errno));
    }
}

Bytes read_memory(pid_t pid, unsigned long at)
{
    Bytes bytes = {};

    for (size_t k = 0; k < bytes.size(); k += sizeof(long)) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, at + k, nullptr);

        if (errno != 0) {
            refuse("the program's memory at %#lx cannot be read: %s", at + k,
                   std::strerror(errno));
        }
        std::memcpy(&bytes[k], &word, sizeof(word));
    }
    return bytes;
}

// The kernel writes through the page's protection, to a copy that is the program's alone.
void write_memory(pid_t pid, unsigned long at, const Bytes &bytes)
{
    for (size_t k = 0; k < bytes.size(); k += sizeof(long)) {
        long word;

        std::memcpy(&word, &bytes[k], sizeof(word));
        if (ptrace(PTRACE_POKEDATA, pid, at + k, word) != 0) {
            refuse("the program's memory at %#lx cannot be written: %s", at + k,
                   std::strerror(errno));
        }
    }
}

// Put 32-bit words, each as its bytes lie in memory, at `at`.
template <size_t N> void put(Bytes &bytes, size_t at, const uint32_t (&words)[N])
{
    static_assert(sizeof(words) <= PAGE_USED);
    std::memcpy(&bytes[at], words, sizeof(words));
}

// Have the program make the mmap call that gives it its page.  The call is made from the first
// bytes of the entry's page, the one place known to be executable, and they are put back; the
// registers are left as the call leaves them, and attach writes them all.  The page is locked in
// memory, as a program that carries a marker locks its own.
// PLAN 02 §5.1: "An unreadable marker page gates the context off until the next address-space
// event; residency of the marker page is the user's contract"
unsigned long map_page(pid_t pid, const Regs &entry, unsigned long page_size)
{
    const unsigned long site = entry[ISA.pc] & ~(page_size - 1);
    const unsigned long args[6] = { 0, page_size, PROT_READ | PROT_EXEC,
                                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_LOCKED, ~0ul, 0 };
    const Bytes kept = read_memory(pid, site);
    Bytes call = kept;
    Regs regs = entry;

    put(call, 0, { ISA.syscall });
    regs[ISA.pc] = site;
    regs[ISA.number] = SYS_mmap;
    for (size_t k = 0; k < ISA.passed; k++) {
        regs[ISA.args[k]] = args[k];
    }
#if defined(__mips__)
    put(call, 8, { static_cast<uint32_t>(args[4]), static_cast<uint32_t>(args[5]) });
    regs[STACK] = site + 8 - 16;
#endif
    write_memory(pid, site, call);
    write_registers(pid, regs);
    // One stop as the call is entered and one as it returns.
    for (int k = 0; k < 2; k++) {
        ptrace(PTRACE_SYSCALL, pid, nullptr, nullptr);
        await_stop(pid, SIGTRAP | 0x80, PTRACE_SYSCALL);
    }
    regs = read_registers(pid);
    write_memory(pid, site, kept);

    unsigned long page = regs[ISA.result];
#if defined(__mips__)
    bool failed = regs[FAILED] != 0;
#else
    bool failed = page > -4096ul;
#endif
    if (failed || page % page_size != 0) {
        refuse("the program cannot be given a page for the marker (mmap: %#lx)", page);
    }
    return page;
}

// PLAN 04 §1.1: "the START/END byte sequences per ISA (the same encodings `cst_attach` writes)"
// The jump goes through the register the marker loads: x86-64 needs none.
Bytes marked_page(unsigned long entry)
{
    CstMarkerSeq start = {};
    Bytes page = {};

    cst_marker_seq(ISA.name, CST_MARKER_MAGIC, &start);
    std::memcpy(&page[0], &entry, sizeof(entry));
    std::memcpy(&page[MARKER_AT], start.bytes, start.len);
    const size_t jump = MARKER_AT + start.len;
#if defined(__x86_64__)
    const int32_t back = -static_cast<int32_t>(jump + 6);
    const uint8_t code[2] = { 0xff, 0x25 };                 // jmp *back(%rip)

    std::memcpy(&page[jump], code, sizeof(code));
    std::memcpy(&page[jump + sizeof(code)], &back, sizeof(back));
#elif defined(__aarch64__)
    static_assert(CST_MARKER_MAX_BYTES + MARKER_AT == 32);
    put(page, jump, { 0x58000009u | (0x7fff8u << 5),        // ldr x9, .-32
                      0xd61f0120u });                       // br x9
#elif defined(__riscv)
    static_assert(CST_MARKER_MAX_BYTES + MARKER_AT == 32);
    put(page, jump, { 0x00000317u,                          // auipc t1, 0
                      0xfe033303u,                          // ld t1, -32(t1)
                      0x00030067u });                       // jr t1
#else
    put(page, jump, { 0x3c080000u | (static_cast<uint32_t>(entry) >> 16),       // lui $t0
                      0x35080000u | (static_cast<uint32_t>(entry) & 0xffffu),   // ori $t0
                      0x01000008u,                          // jr $t0
                      0x00000000u });
#endif
    return page;
}

// Confine the program to processor `cpu`, or where that is negative to the first of those it may
// run on, as the tool's documents have it do.
// PLAN 02 §10: "`wpprune` (§6.2), `icount` and `symbol` windows (§8.1), `histogram`, `iframe_rate`
// and the stats log (§8.6), the SimPoint file naming (§8.6), `cst_attach` (§8.4)."
void confine(pid_t pid, long cpu)
{
    cpu_set_t set;

    if (cpu < 0) {
        if (sched_getaffinity(pid, sizeof(set), &set) != 0) {
            refuse("the program's processors cannot be read: %s", std::strerror(errno));
        }
        for (cpu = 0; cpu < CPU_SETSIZE - 1 && !CPU_ISSET(cpu, &set); cpu++) {
        }
    }
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(pid, sizeof(set), &set) != 0) {
        refuse("the program cannot be confined to processor %ld: %s", cpu, std::strerror(errno));
    }
}

// Start the program; it is left stopped where execve has mapped it.
// PLAN 02 §8.4: "at its entry point once `exec` has mapped it"
// PLAN 02 §8.4: "`cst_attach` writes the marker into a program that has none, at its entry point"
pid_t start(char **command)
{
    pid_t pid = fork();

    if (pid < 0) {
        refuse("no process for the program: %s", std::strerror(errno));
    }
    if (pid == 0) {
        // A file that is named, and that the kernel cannot run, is not for the shell to read as
        // a script, which is what execvp would make of it.
        if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) == 0) {
            (std::strchr(command[0], '/') ? execv : execvp)(command[0], command);
        }
        std::fprintf(stderr, "cst_attach: %s: %s\n", command[0], std::strerror(errno));
        _exit(NOT_RUN);
    }
    await_stop(pid, SIGTRAP, PTRACE_CONT);
    if (ptrace(PTRACE_SETOPTIONS, pid, nullptr, PTRACE_O_EXITKILL | PTRACE_O_TRACESYSGOOD) != 0) {
        int why = errno;

        kill(pid, SIGKILL);
        refuse("the program cannot be traced: %s", std::strerror(why));
    }
    return pid;
}

// PLAN 02 §8.4: "START latches the marker's virtual address and opens the window there for the
// process that ran it"
void attach(pid_t pid)
{
    const Regs entry = read_registers(pid);

    if (entry[ISA.pc] % ISA.aligned != 0) {
        refuse("the program's entry %#lx is not %s code", entry[ISA.pc], ISA.name);
    }
    const unsigned long page =
        map_page(pid, entry, static_cast<unsigned long>(sysconf(_SC_PAGESIZE)));
    Regs regs = entry;

    write_memory(pid, page, marked_page(entry[ISA.pc]));
    regs[ISA.pc] = page + MARKER_AT;
    write_registers(pid, regs);
}

[[noreturn]] void usage()
{
    refuse("usage: cst_attach [--pin-cpu N | --no-pin] PROGRAM [ARGUMENT ...]");
}

} // namespace

// The program is confined to one processor unless --no-pin is given: --pin-cpu names it.  The
// tool ends as the program does.
int main(int argc, char **argv)
{
    bool pinned = true;
    long cpu = -1;
    int at = 1;

    for (; at < argc && argv[at][0] == '-'; at++) {
        if (std::strcmp(argv[at], "--no-pin") == 0) {
            pinned = false;
        } else if (std::strcmp(argv[at], "--pin-cpu") == 0 && at + 1 < argc) {
            char *end = nullptr;

            cpu = std::strtol(argv[++at], &end, 10);
            if (end == argv[at] || *end != '\0' || cpu < 0 || cpu >= CPU_SETSIZE) {
                refuse("--pin-cpu %s names no processor", argv[at]);
            }
        } else {
            usage();
        }
    }
    if (at >= argc || (!pinned && cpu >= 0)) {
        usage();
    }

    const pid_t pid = start(argv + at);
    int status = 0;

    if (pinned) {
        confine(pid, cpu);
    }
    attach(pid);
    if (ptrace(PTRACE_DETACH, pid, nullptr, nullptr) != 0) {
        refuse("the program cannot be released: %s", std::strerror(errno));
    }
    if (waitpid(pid, &status, 0) != pid) {
        refuse("the program's end cannot be read: %s", std::strerror(errno));
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

#else

// PLAN 02 §8.4: "and refuses a guest it does not cover rather than mis-inject"
int main()
{
    std::fputs("cst_attach: refused: this build is for a guest that is not covered: Linux on "
               "x86-64, AArch64, RV64 or 32-bit little-endian MIPS before Release 6 is\n", stderr);
    return 125;
}

#endif
