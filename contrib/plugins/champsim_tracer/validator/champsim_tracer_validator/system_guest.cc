/*
 * ChampSim Tracer validator: the marked process of the system-mode cells
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * PLAN 04 §7: "system cells: marked process traced whole; fault continuation ranges; thread ids
 * stable across a `clone`-heavy guest"
 * The one marked program a Linux guest runs.  Between its START and END markers it does each
 * thing the cells judge, a number of times that is fixed when it is built, and before END it
 * prints what it did and what it knows of itself, on lines that begin SYSTEM_GUEST:
 *   MAPS           before START: what follows, to the next such line, is all it has mapped
 *   HELD va n pfn perms   n pages of its own from va on, there, on physical pages from pfn on
 *   SPECIAL va n   n pages of the kernel's own making in its address space
 *   PAGE va pfn    a page of its own and the physical page it is on, by its pagemap
 *   CROSS va       where the block that runs over a page's end begins
 *   WINDOW ns=n    the guest time the window took by the guest's own clock
 *   DID name=n ... how often each thing was done
 *   OUTLIVED       after END: a traced run ends at END and never prints it
 * Addresses, counts of pages and physical pages are in hexadecimal and in units of 4 KiB.  With
 * the word `twins` for a third argument it does one thing alone between its markers: two of its
 * threads enter the kernel at one stack pointer, each on a processor of its own.
 * An instruction the cells count is a `nop` or the instruction itself at a symbol of the
 * program, sg_*_at; the counts come from the command line (system.py's COUNTS), the register the
 * markers clobber as MARK_CLOBBER, the bytes the START marker is alone in as MARKER_PAGE, and
 * the marker macros from system_markers.
 * PLAN 04 §4.2: "a marked guest process under each `*-softmmu` target: content gate, thread
 * naming across `clone`/`exec`/signals, fault continuations, `interrupts=0/1`"
 */
#include <cerrno>
#include <csetjmp>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

asm(".include \"markers.inc\"");

/* One instruction at a symbol of its own: what a cell counts the executions of. */
#define COUNTED(name) asm volatile(#name ": nop")
#define APART __attribute__((noinline, noclone))

static volatile long sink;
static volatile int signals, turns, on_stack, left_stack, waiting, aged, bare_begun, trapped;
static volatile int fetched, refused, moved;
static int bares;
static pid_t bare_tid;
static pthread_t starter;
static sigjmp_buf left, back;
static long page;
static char stack_memory[65536];
static char still[65536];
alignas(16) static char bare_stacks[BARE][32768];

/* PLAN 02 §8.4: "START latches the marker's virtual address and opens the window there for the
 * process that ran it"
 * The two markers have a section of their own and each begins MARKER_PAGE bytes, a multiple of
 * every target's page size, so START is alone in its own: once it has run nothing executes its
 * page, and the page's translation stays as the kernel leaves it. */
#define MARKER __attribute__((noinline, noclone, section(".sg_marker"), aligned(MARKER_PAGE)))

MARKER void start_marker()
{
    asm volatile("START_SEQ" ::: MARK_CLOBBER, "memory");
}

MARKER void end_marker()
{
    asm volatile("END_SEQ" ::: MARK_CLOBBER, "memory");
}

/* ---- loops whose length is known ---- */

/* PLAN 04 §7: "system cells: marked process traced whole; fault continuation ranges" */
APART void sg_spin()
{
    for (long i = 0; i < SPINS; i++) {
        COUNTED(sg_spin_at);
        sink += i * 3;
    }
}

APART void sg_calls()
{
    for (int i = 0; i < CALLS; i++) {
        COUNTED(sg_calls_at);
        sink += syscall(SYS_getpid);
    }
}

/* ---- exceptions ---- */

/* PLAN 02 §3.1: "the stretch before the fault is emitted at the fault, the handler's blocks
 * follow at depth +1 under the same thread, and the resumption is a continuation." */
APART void sg_touch(volatile char *p)
{
    for (long i = 0; i < PAGES; i++) {
        COUNTED(sg_touch_at);
        p[i * page] = static_cast<char>(i);
    }
}

void sg_on_trap(int)
{
    trapped = trapped + 1;
    siglongjmp(back, 1);
}

/* PLAN 02 §3.1: "A fault that re-executes its instruction (page fault, TLB refill, illegal
 * instruction)"
 * The program leaves the handler for another place, so the instruction never retires. */
APART void sg_illegal()
{
#if defined(__riscv)
    asm volatile("sg_illegal_at: .half 0\n .balign 4");
#elif defined(__aarch64__)
    asm volatile("sg_illegal_at: .word 0");
#elif defined(__x86_64__)
    asm volatile("sg_illegal_at: .byte 0x06");          /* PUSH ES, which 64-bit mode has not */
#else
    asm volatile("sg_illegal_at: .word 0x0000003f");
#endif
}

/* PLAN 02 §3.2: "An exception taken after the instruction completes (syscall, unconditional
 * trap, firing conditional trap)" */
APART void sg_trap()
{
#if defined(__riscv)
    asm volatile("sg_trap_at: ebreak");
#elif defined(__aarch64__)
    asm volatile("sg_trap_at: brk #0");
#elif defined(__x86_64__)
    asm volatile("sg_trap_at: int3");
#else
    asm volatile("sg_trap_at: break");
#endif
}

#ifdef __mips__
APART void sg_trap_if()
{
    asm volatile("li $8, 1\n"
                 "sg_quiet_at: teq $8, $0\n"
                 "sg_fires_at: teq $0, $0" ::: "$8");
}

/* PLAN 02 §2: "fault in a slot re-executes the branch: neither retires" */
APART void sg_slot(volatile char *fresh)
{
    asm volatile(".set push\n .set noreorder\n"
                 "sg_branch_at: b 1f\n"
                 "sg_slot_at: sb $0, 0(%0)\n"
                 "1: nop\n .set pop" :: "r"(fresh) : "memory");
}
#endif

static void sg_traps(volatile char *fresh)
{
    void (*const cases[])() = {
        sg_illegal, sg_trap,
#ifdef __mips__
        sg_trap_if,
#endif
    };

    for (void (*const one)() : cases) {
        if (sigsetjmp(back, 1) == 0) {
            one();
        }
    }
#ifdef __mips__
    sg_slot(fresh);
#endif
    sink += fresh[0];
}

/* The code of a block that runs over the end of a page: CROSS_BACK bytes before the end lies
 * its first instruction, and the page's end is inside its second where the target's
 * instructions differ in length, and at its start where they do not. */
#if defined(__riscv)
#define CROSS_BACK 4
asm(".text\n .balign 4\nsg_cross_code: .half 1\n .half 0x0013, 0x0010\n .half 0x8067, 0\n"
    "sg_cross_end:");
#elif defined(__aarch64__)
#define CROSS_BACK 4
asm(".text\n .balign 4\nsg_cross_code: nop\n nop\n ret\nsg_cross_end:");
#elif defined(__x86_64__)
#define CROSS_BACK 3
asm(".text\nsg_cross_code: nop\n .byte 0xb8, 0, 0, 0, 0\n ret\nsg_cross_end:");
#else
#define CROSS_BACK 4
asm(".text\n .balign 4\n .set push\n .set noreorder\n"
    "sg_cross_code: nop\n nop\n jr $31\n nop\n .set pop\nsg_cross_end:");
#endif
extern const char sg_cross_code[] __attribute__((visibility("hidden")));
extern const char sg_cross_end[] __attribute__((visibility("hidden")));
static char *cross_pages;

/* The second page may be executed from here on, and the fetch is made again.  It faults once:
 * a second fault is none the program has made. */
void sg_on_fetch(int)
{
    if (fetched) {
        _exit(3);
    }
    fetched = fetched + 1;
    mprotect(cross_pages + page, page, PROT_READ | PROT_EXEC);
}

/* PLAN 02 §3.1: "An **instruction-fetch fault** inside a block has no instruction: the block's
 * template, known only up to there, is completed under the same id when the rest is fetched." */
static void sg_cross()
{
    void *p = mmap(nullptr, 2 * page, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED) {
        return;
    }
    cross_pages = static_cast<char *>(p);
    char *const code = cross_pages + page - CROSS_BACK;
    const size_t size = sg_cross_end - sg_cross_code;

    std::memcpy(code, sg_cross_code, size);
    __builtin___clear_cache(code, code + size);
    mprotect(cross_pages + page, page, PROT_NONE);
    reinterpret_cast<void (*)()>(code)();
    std::printf("SYSTEM_GUEST_CROSS %lx\n", reinterpret_cast<unsigned long>(code));
}

/* PLAN 02 §3.3: "A handler that returns somewhere other than where it was entered (a fixup, a
 * signal, another task) still ends its level"
 * The kernel's own store to an address the program has nothing at. */
APART void sg_refused()
{
    COUNTED(sg_refused_at);
    if (syscall(SYS_uname, reinterpret_cast<void *>(8)) == -1 && errno == EFAULT) {
        refused = refused + 1;
    }
}

/* ---- threads ---- */

APART void sg_on_signal(int)
{
    COUNTED(sg_on_signal_at);
    signals = signals + 1;
}

/* PLAN 02 §5.2: "A stack-pointer change the kernel makes (a signal frame, `sigaltstack`,
 * `sigreturn`) is never a new thread"
 * The first worker of a wave signals the thread that started it.  That thread is not running:
 * the kernel switched it out where it starts or awaits its workers, and builds the handler's
 * frame after it has switched the thread back in, so the thread returns to user on a stack
 * pointer it never entered the kernel at, with a switch behind it.  The worker goes on once
 * the handler ran. */
static void sg_signal_starter(long worker)
{
    const int before = signals;

    if (worker == 0) {
        pthread_kill(starter, SIGUSR1);
        while (signals == before) {
            sched_yield();
        }
    }
}

/* PLAN 02 §5.2: "A thread keeps its id across CPU migration `[01 §3.6]`."
 * The calling thread moves to processor `cpu`; where there is none of that number the kernel
 * refuses, and the thread stays. */
static void sg_move(int cpu)
{
    cpu_set_t set;
    const int before = sched_getcpu();

    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    sched_setaffinity(0, sizeof set, &set);
    if (sched_getcpu() != before) {
        __atomic_fetch_add(&moved, 1, __ATOMIC_RELAXED);
    }
}

APART void *sg_worker(void *arg)
{
    const long n = reinterpret_cast<long>(arg);

    sg_signal_starter(n);
    for (int i = 0; i < ITERATIONS; i++) {
        COUNTED(sg_worker_at);
        sink += syscall(SYS_getpid) + n;
        if (i % 8 == 0) {
            sg_move((i / 8 + n) % 2);
        }
        sched_yield();
    }
    return nullptr;
}

static void sg_waves()
{
    pthread_t t[WORKERS];

    for (int wave = 0; wave < WAVES; wave++) {
        for (long i = 0; i < WORKERS; i++) {
            pthread_create(&t[i], nullptr, sg_worker, reinterpret_cast<void *>(i));
        }
        for (pthread_t worker : t) {
            pthread_join(worker, nullptr);
        }
    }
}

/* PLAN 02 §5.2: "shared by a `clone` without a new TLS, absent on MIPS without `UserLocal`"
 * A thread made with no TLS of its own holds the per-thread pointer of the thread that made it,
 * so a kernel that switches between the two writes the register to the value it holds.  It
 * keeps no per-thread state, and takes turns with its maker for as long as it runs. */
APART int sg_bare(void *arg)
{
    const long n = reinterpret_cast<long>(arg);

    bare_begun = 1;
    for (int i = 0; i < ITERATIONS; i++) {
        COUNTED(sg_bare_at);
        sink += syscall(SYS_getpid) + n;
        sched_yield();
    }
    return 0;
}

/* The starter, and every thread it makes from here on, runs on the first processor alone: the
 * kernel then switches between it and a thread that holds its pointer there, whatever the
 * machine's other processor does.
 * PLAN 02 §5.2: "**Where the architecture cannot tell threads apart** (equal thread-pointer
 * values switched in the" */
static void sg_stay()
{
    cpu_set_t set;

    CPU_ZERO(&set);
    CPU_SET(0, &set);
    sched_setaffinity(0, sizeof set, &set);
}

/* The starter makes each such thread on a stack of the thread's own and goes on once it has
 * ended, which the kernel says by clearing the word.  Every other one it awaits computing,
 * under a policy whose threads take the processor from no thread as they wake: the thread
 * first runs where an interrupt takes the processor from the starter, switched in inside the
 * interrupt's handler.  The rest it yields to at once: those first run inside a call the
 * starter makes. */
static void sg_bares()
{
    const int flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD |
                      CLONE_SYSVSEM | CLONE_CHILD_CLEARTID;
    const struct sched_param none = {};

    sg_stay();
    for (long i = 0; i < BARE; i++) {
        char *const top = bare_stacks[i] + sizeof bare_stacks[i];

        bare_begun = 0;
        bare_tid = 1;
        sched_setscheduler(0, i % 2 ? SCHED_OTHER : SCHED_BATCH, &none);
        if (clone(sg_bare, top, flags, reinterpret_cast<void *>(i), nullptr, nullptr,
                  &bare_tid) < 0) {
            break;
        }
        while (i % 2 == 0 && !bare_begun) {
        }
        sched_setscheduler(0, SCHED_OTHER, &none);
        while (__atomic_load_n(&bare_tid, __ATOMIC_ACQUIRE)) {
            sched_yield();
        }
        bares += bare_begun;
    }
}

/* PLAN 02 §5.2: "So a stack switch in user mode (user-level threads, fibers, `longjmp`) changes
 * no thread, and a thread whose stack migrated is simply resumed at its new stack pointer"
 * The handler that runs on the stack the program gives the kernel for it.  It calls nothing and
 * keeps nothing, so it spins at the stack pointer the kernel entered it at, and the interrupt
 * that takes the processor from the first thread to run it enters the kernel there. */
APART void sg_on_stack(int)
{
    COUNTED(sg_on_stack_at);
    on_stack = on_stack + 1;
    while (!left_stack) {
    }
}

/* The first thread leaves the handler this one interrupts, and the stack with it, for good: no
 * return to user is ever made at the stack pointer that handler was interrupted at. */
void sg_leave(int)
{
    siglongjmp(left, 1);
}

static void *sg_stack_sender(void *)
{
    while (!on_stack) {
        sched_yield();
    }
    pthread_kill(starter, SIGURG);
    return nullptr;
}

/* The stack is the calling thread's signal stack, or with SS_DISABLE no more. */
static void sg_stack(int flags)
{
    stack_t stack = {};

    stack.ss_sp = stack_memory;
    stack.ss_size = sizeof stack_memory;
    stack.ss_flags = flags;
    sigaltstack(&stack, nullptr);
}

/* PLAN 02 §5.2: "A thread is named by its user stack pointer at the true endpoints of its kernel
 * excursions, in its address space"
 * A thread the stack is handed to.  The kernel builds the handler's frame where it built the
 * first thread's, so this thread returns to user at the stack pointer that thread's entry was
 * left at, having entered the kernel elsewhere: the first of them with the signal it raised
 * itself held until its wait, no switch between; the others out of the wait, switched in once
 * the starter sends it. */
APART void *sg_stack_user(void *arg)
{
    const long n = reinterpret_cast<long>(arg);
    sigset_t held, before;

    sg_stack(0);
    sigemptyset(&held);
    sigaddset(&held, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &held, &before);
    if (n == 0) {
        raise(SIGUSR2);
    } else {
        waiting = 1;
    }
    sigsuspend(&before);
    for (int i = 0; i < ITERATIONS; i++) {
        COUNTED(sg_stack_user_at);
        sink += syscall(SYS_getpid) + n;
    }
    return nullptr;
}

/* The starter takes a signal on the stack and leaves the handler by another signal's, sent it
 * while the handler spins; then each further thread takes the signal there in its turn. */
static void sg_stacks()
{
    const struct timespec nap = { 0, 20000000 };
    pthread_t sender, user;

    sg_stack(0);
    if (sigsetjmp(left, 1) == 0) {
        pthread_create(&sender, nullptr, sg_stack_sender, nullptr);
        raise(SIGUSR2);
    }
    left_stack = 1;
    pthread_join(sender, nullptr);
    sg_stack(SS_DISABLE);
    for (long i = 0; i < STACKS; i++) {
        waiting = 0;
        pthread_create(&user, nullptr, sg_stack_user, reinterpret_cast<void *>(i));
        if (i != 0) {
            while (!waiting) {
                sched_yield();
            }
            nanosleep(&nap, nullptr);
            pthread_kill(user, SIGUSR2);
        }
        pthread_join(user, nullptr);
    }
}

/* ---- the gate ---- */

/* PLAN 02 §5.1: "At every committed change of the address space governing execution, the bytes
 * at that address are read through the live context, as the tracer's own read and not the
 * guest's (so the guest's access restrictions, PAN or SMAP, never apply to it)"
 * A turn asks system_other for a byte and waits for it: this process cannot go on until that
 * one has run, so the kernel changes the address space to that program's and back to this
 * one's, at kernel privilege. */
static bool sg_turn(int ask, int answer, char turn)
{
    const char asked = turn;

    return write(ask, &turn, 1) == 1 && read(answer, &turn, 1) == 1 && turn == asked + 1;
}

/* A turn the other program took: it alone answers with the byte after the one asked. */
APART void sg_turns(int ask, int answer)
{
    for (int i = 0; i < TURNS; i++) {
        if (sg_turn(ask, answer, static_cast<char>(i))) {
            COUNTED(sg_took_at);
            turns = turns + 1;
        }
    }
}

/* PLAN 02 §5.1: "An unreadable marker page gates the context off until the next address-space
 * event; residency of the marker page is the user's contract"
 * The marker's page stays resident, and the kernel still withholds its translation: Linux ages
 * a page by clearing the accessed state of its leaf, on MIPS the leaf's valid bit, and the
 * page's next access sets it again, through a fault where the processor does not itself.  No
 * access is made to the marker's page here.  A byte of each of SPREAD pages is read first, so
 * that no translation made before is left in a TLB the kernel does not flush as it ages (MIPS
 * keeps 64 entries): what the marker's page then has is the aged leaf alone. */
static bool sg_age()
{
    void *spread = mmap(nullptr, SPREAD * page, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    const int refs = open("/proc/self/clear_refs", O_WRONLY);
    bool cleared = false;

    for (long i = 0; spread != MAP_FAILED && i < SPREAD; i++) {
        sink += static_cast<volatile char *>(spread)[i * page];
    }
    if (refs >= 0) {
        cleared = write(refs, "1", 1) == 1;
        close(refs);
    }
    return spread != MAP_FAILED && cleared;
}

/* What the program runs after the turn it takes with its pages aged. */
APART void sg_aged()
{
    COUNTED(sg_aged_at);
    aged = aged + 1;
}

/* ---- what the program knows of itself ---- */

/* PLAN 04 §2.4: "the DATA walk at the current privilege succeeds and lands in RAM (false for a
 * device or no translation)"
 * The physical page of an address by the kernel's own word: bits 0 to 54 of its pagemap entry,
 * where bit 63 says the page is present.  Pages are named in units of 4 KiB. */
static void sg_say_page(int map, const volatile void *at)
{
    const unsigned long va = reinterpret_cast<unsigned long>(at);
    uint64_t row = 0;

    if (pread(map, &row, sizeof row, va / page * sizeof row) == sizeof row && row >> 63) {
        const unsigned long long frame = (row & ((1ULL << 55) - 1)) * (page / 4096) +
                                         va % page / 4096;
        std::printf("SYSTEM_GUEST_PAGE %lx %llx\n", va >> 12, frame);
    }
}

/* A run of the program's pages: where it is, how long, the physical page it begins on, and what
 * may be done there (as a leaf of the mappings member says it: 1 read, 2 write, 4 execute). */
struct Held {
    unsigned long va, n;
    unsigned long long pfn;
    unsigned int perms;
};
static Held held[2][2048], special[16];
static int n_held[2], n_special;
static char maps_text[16384];

/* PLAN 02 §9.6: "The member answers one question — which pages fault and which do not, at the
 * open — and carries nothing else"
 * The pages of one area that are there, each read once first: a page the kernel put there ahead
 * of any access may have a leaf the first access would fault on. */
static void sg_look_area(Held (&rows)[2048], int &n, int map, const Held &area)
{
    for (unsigned long at = area.va; at < area.va + area.n * 4096; at += page) {
        uint64_t row = 0;

        if (pread(map, &row, sizeof row, at / page * sizeof row) != sizeof row || !(row >> 63)) {
            continue;
        }
        sink += *reinterpret_cast<const volatile char *>(at);
        const unsigned long long pfn = (row & ((1ULL << 55) - 1)) * (page / 4096);
        Held *const last = n > 0 ? &rows[n - 1] : nullptr;
        if (last != nullptr && last->perms == area.perms && last->va + last->n == at >> 12 &&
            last->pfn + last->n == pfn) {
            last->n += page / 4096;
        } else if (n < 2048) {
            rows[n++] = Held{ at >> 12, static_cast<unsigned long>(page / 4096), pfn, area.perms };
        }
    }
}

/* Every page the program has, by the kernel's own two accounts of it, maps and pagemap.  An area
 * whose name begins `[v` is of the kernel's making. */
static void sg_look(int which)
{
    const int maps = open("/proc/self/maps", O_RDONLY);
    const int map = open("/proc/self/pagemap", O_RDONLY);
    size_t size = 0;

    for (ssize_t got; size + 1 < sizeof maps_text &&
                      (got = read(maps, maps_text + size, sizeof maps_text - 1 - size)) > 0;) {
        size += got;
    }
    maps_text[size] = '\0';
    n_held[which] = n_special = 0;
    for (char *line = maps_text, *end; (end = std::strchr(line, '\n')) != nullptr; line = end + 1) {
        char *at = line;
        *end = '\0';
        const unsigned long lo = std::strtoul(at, &at, 16), hi = std::strtoul(at + 1, &at, 16);
        const unsigned int perms = (at[1] == 'r') | (at[2] == 'w') << 1 | (at[3] == 'x') << 2;
        if (std::strstr(at, "[v") == nullptr) {
            sg_look_area(held[which], n_held[which], map, Held{ lo, (hi - lo) / 4096, 0, perms });
        } else if (n_special < 16) {
            special[n_special++] = Held{ lo >> 12, (hi - lo) / 4096, 0, perms };
        }
    }
    close(map);
    close(maps);
}

/* Whether the last two looks at the program's pages found the same. */
static bool sg_held_still()
{
    for (int i = 0; i < n_held[0]; i++) {
        const Held &a = held[0][i], &b = held[1][i];
        if (a.va != b.va || a.n != b.n || a.pfn != b.pfn || a.perms != b.perms) {
            return false;
        }
    }
    return n_held[0] == n_held[1];
}

/* PLAN 02 §9.6: "The page mappings in force when the segment opens are recorded as a separate
 * member of the trace container"
 * What the program has mapped, said ahead of START and looked at again after it is said: it is
 * what is there at START once nothing the saying touched is new. */
static void sg_say_held()
{
    std::memset(held, 1, sizeof held);
    std::memset(special, 1, sizeof special);
    std::memset(maps_text, 1, sizeof maps_text);
    sg_look(1);
    for (int tries = 0; tries < 8; tries++) {
        std::memcpy(held[0], held[1], sizeof held[0]);
        n_held[0] = n_held[1];
        std::printf("SYSTEM_GUEST_MAPS\n");
        for (int i = 0; i < n_held[0]; i++) {
            const Held &row = held[0][i];
            std::printf("SYSTEM_GUEST_HELD %lx %lx %llx %x\n", row.va, row.n, row.pfn, row.perms);
        }
        for (int i = 0; i < n_special; i++) {
            std::printf("SYSTEM_GUEST_SPECIAL %lx %lx\n", special[i].va, special[i].n);
        }
        std::fflush(stdout);
        sg_look(1);
        if (sg_held_still()) {
            return;
        }
    }
}

/* PLAN 02 §5.2: "Where the architecture cannot tell threads apart** (equal thread-pointer
 * values switched in the"
 * Two threads, each on a processor of its own, that make each of their calls at one and the same
 * stack pointer: what the architecture shows of the one's entry and return is what it shows of
 * the other's.  Nothing is kept on that stack, and no signal is sent them. */
#if !defined(__mips__)
alignas(16) static char twin_stack[4096];
static volatile int twins_ready;

APART static void sg_twin_call(char *top)
{
#if defined(__riscv)
    asm volatile("mv t3, sp\n mv sp, %0\n li a7, 172\n ecall\n mv sp, t3"
                 :: "r"(top) : "a0", "a7", "t3", "memory");
#elif defined(__aarch64__)
    asm volatile("mov x9, sp\n mov sp, %0\n mov x8, #172\n svc #0\n mov sp, x9"
                 :: "r"(top) : "x0", "x8", "x9", "memory");
#else
    asm volatile("mov %%rsp, %%r12\n mov %0, %%rsp\n mov $39, %%eax\n syscall\n mov %%r12, %%rsp"
                 :: "r"(top) : "rax", "rcx", "r11", "r12", "memory");
#endif
}

static void *sg_twin(void *arg)
{
    cpu_set_t set;

    CPU_ZERO(&set);
    CPU_SET(reinterpret_cast<long>(arg), &set);
    sched_setaffinity(0, sizeof set, &set);
    __atomic_fetch_add(&twins_ready, 1, __ATOMIC_SEQ_CST);
    while (twins_ready < 2) {
    }
    for (int i = 0; i < SPINS; i++) {
        sg_twin_call(twin_stack + sizeof twin_stack);
    }
    return nullptr;
}

static void sg_twins()
{
    pthread_t t[2];

    for (long i = 0; i < 2; i++) {
        pthread_create(&t[i], nullptr, sg_twin, reinterpret_cast<void *>(i));
    }
    for (pthread_t twin : t) {
        pthread_join(twin, nullptr);
    }
}
#else
static void sg_twins()
{
}
#endif

/* The handlers of the signals the program takes. */
static void sg_handlers()
{
    const struct {
        int signal;
        void (*handler)(int);
        int flags;
    } rows[] = {
        { SIGUSR1, sg_on_signal, 0 }, { SIGURG, sg_leave, 0 }, { SIGUSR2, sg_on_stack, SA_ONSTACK },
        { SIGILL, sg_on_trap, 0 }, { SIGTRAP, sg_on_trap, 0 }, { SIGSEGV, sg_on_fetch, 0 },
    };

    for (const auto &row : rows) {
        struct sigaction sa = {};

        sa.sa_handler = row.handler;
        sa.sa_flags = row.flags;
        sigaction(row.signal, &sa, nullptr);
    }
}

/* PLAN 02 §7.2: "The tracer's own cost, instrumentation and excursions alike, shifts
 * guest-visible time as little as possible, and the remaining shift is measured and reported" */
static void sg_say(const struct timespec &opened, const volatile char *fresh)
{
    struct timespec now;
    const int map = open("/proc/self/pagemap", O_RDONLY);

    for (long i = 0; i < PAGES; i++) {
        sg_say_page(map, fresh + i * page);
    }
    sg_say_page(map, reinterpret_cast<const void *>(start_marker));
    sg_say_page(map, still + sizeof still / 2);
    close(map);
    clock_gettime(CLOCK_MONOTONIC, &now);
    std::printf("SYSTEM_GUEST_WINDOW ns=%lld\n",
                (now.tv_sec - opened.tv_sec) * 1000000000LL + now.tv_nsec - opened.tv_nsec);
    std::printf("SYSTEM_GUEST_DID signals=%d turns=%d stacks=%d aged=%d bares=%d trapped=%d "
                "fetched=%d refused=%d moved=%d\n", signals, turns, on_stack, aged, bares, trapped,
                fetched, refused, moved);
    std::fflush(stdout);
}

/* PLAN 02 §5.2: "User threads are admitted mid-trace and may spawn and die after the latch
 * `[ruling 2026-08-17]`." */
static void sg_run(int ask, int answer)
{
    struct timespec opened;

    clock_gettime(CLOCK_MONOTONIC, &opened);
    sg_spin();
    void *p = mmap(nullptr, (PAGES + 1) * page, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        return;
    }
    volatile char *const fresh = static_cast<char *>(p);

    sg_touch(fresh);
    sg_calls();
    sg_traps(fresh + PAGES * page);
    sg_cross();
    sg_refused();
    for (int i = 0; i < SIGNALS; i++) {
        raise(SIGUSR1);
    }
    sg_turns(ask, answer);
    sg_waves();
    sg_bares();
    sg_stacks();
    if (sg_age() && sg_turn(ask, answer, TURNS)) {
        sg_aged();
    }
    sg_say(opened, fresh);
}

/* PLAN 02 §9.4: "each thread's full register file at its first appearance in a segment"
 * A register no general one gives the value of, as the program sets it just ahead of START and
 * leaves it: the program's own register file, which the segment begins with, holds the value. */
APART static void sg_open()
{
    static const uint64_t kept = KEPT_VALUE;

#if defined(__riscv)
    asm volatile("fld fs11, 0(%0)" :: "r"(&kept) : "fs11");
#elif defined(__aarch64__)
    asm volatile("ldr q31, [%0]\n dup v31.2d, v31.d[0]" :: "r"(&kept) : "v31");
#elif defined(__x86_64__)
    asm volatile("movq (%0), %%xmm15" :: "r"(&kept) : "xmm15");
#else
    asm volatile("ldc1 $f30, 0(%0)" :: "r"(&kept) : "$f30");
#endif
    start_marker();
}

int main(int argc, char **argv)
{
    if (argc != 3 && (argc != 4 || std::strcmp(argv[3], "twins") != 0)) {
        return 2;
    }
    page = sysconf(_SC_PAGESIZE);
    std::memset(still, 1, sizeof still);
    /* Either program makes the two pipes, whichever comes first, and both open them in one
     * order: each open waits for the other program's. */
    mkfifo(argv[1], 0600);
    mkfifo(argv[2], 0600);
    const int ask = open(argv[1], O_WRONLY);
    const int answer = open(argv[2], O_RDONLY);

    starter = pthread_self();
    sg_handlers();
    sink += *reinterpret_cast<const volatile char *>(start_marker);
    if (argc == 4) {
        start_marker();
        sg_twins();
        end_marker();
    } else {
        sg_say_held();
        sg_open();
        sg_run(ask, answer);
        end_marker();
    }
    std::printf("SYSTEM_GUEST_OUTLIVED\n");
    return 0;
}
