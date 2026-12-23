/*
 * ChampSim Tracer validator: the marked process of the system-mode cells
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The one marked program a Linux guest runs.  Between its START and END markers it computes,
 * writes the first byte of fresh pages (each write a page fault), makes system calls, takes
 * signals, takes turns with system_other, a program with no marker in it that the guest's init
 * starts beside it, starts worker threads in waves, each of which makes system calls and
 * yields, and the first of which signals it while it waits inside the kernel, makes threads
 * that hold its own per-thread pointer, runs a signal handler on a stack of its own making,
 * which it leaves for good and hands to further threads, and last has the kernel age its pages
 * and takes one more turn.
 * PLAN 02 §5.2: "each live thread's stack is its own memory, so no two live threads of one
 * address space enter or leave the kernel at the same stack pointer"
 * Before END it prints the guest time its window took by its own clock, which the cells hold a
 * traced run's against the bare run's by.
 * PLAN 02 §7.2: "The tracer's own cost, instrumentation and excursions alike, shifts
 * guest-visible time as little as possible, and the remaining shift is measured and reported"
 * After END it prints what it did in one line, which the cells compare between the bare run and
 * the traced ones.  The counts come from the command line (system.py's COUNTS), the register the
 * markers clobber as MARK_CLOBBER, the bytes the START marker is alone in as MARKER_PAGE, and
 * the marker macros from system_markers.
 * PLAN 04 §4.2: "a marked guest process under each `*-softmmu` target: content gate, thread
 * naming across `clone`/`exec`/signals, fault continuations, `interrupts=0/1`"
 */
#include <csetjmp>
#include <cstdio>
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

static volatile long sink;
static volatile int signals;
static volatile int turns;
static volatile int on_stack;
static volatile int left_stack;
static volatile int waiting;
static volatile int aged;
static volatile int bare_begun;
static int bares;
static pid_t bare_tid;
static pthread_t starter;
static sigjmp_buf left;
static char stack_memory[65536];
alignas(16) static char bare_stacks[BARE][32768];

/* PLAN 02 §8.4: "START latches the marker's virtual address and opens the window there for the
 * process that ran it"
 * The marker is alone in MARKER_PAGE bytes, a multiple of every target's page size, and the
 * function after it begins the next: once the marker has run nothing executes its page, so the
 * page's translation stays as the kernel leaves it. */
__attribute__((noinline, aligned(MARKER_PAGE))) void start_marker()
{
    asm volatile("START_SEQ" ::: MARK_CLOBBER, "memory");
}

__attribute__((noinline, aligned(MARKER_PAGE))) void end_marker()
{
    asm volatile("END_SEQ" ::: MARK_CLOBBER, "memory");
}

__attribute__((noinline)) void sg_on_signal(int sig)
{
    signals += sig == SIGUSR1;
}

/* PLAN 02 §5.2: "A stack-pointer change the kernel makes (a signal frame, `sigaltstack`,
 * `sigreturn`) is never a new thread"
 * The first worker of a wave signals the thread that started it.  That thread is not running:
 * the kernel switched it out where it starts or awaits its workers, and builds the handler's
 * frame after it has switched the thread back in, so the thread returns to user on a stack
 * pointer it never entered the kernel at, with a switch behind it.  The worker goes on once
 * the handler ran.  Every worker makes the call, so that each runs sg_worker's own code as
 * often as any other. */
__attribute__((noinline)) void sg_signal_starter(long worker)
{
    const int before = signals;

    if (worker != 0) {
        return;
    }
    pthread_kill(starter, SIGUSR1);
    while (signals == before) {
        sched_yield();
    }
}

__attribute__((noinline)) void *sg_worker(void *arg)
{
    const long n = reinterpret_cast<long>(arg);

    sg_signal_starter(n);
    for (int i = 0; i < ITERATIONS; i++) {
        sink += syscall(SYS_getpid) + n;
        sched_yield();
    }
    return nullptr;
}

/* PLAN 02 §5.2: "shared by a `clone` without a new TLS, absent on MIPS without `UserLocal`"
 * A thread made with no TLS of its own holds the per-thread pointer of the thread that made it,
 * so a kernel that switches between the two writes the register to the value it holds.  It
 * keeps no per-thread state, and takes turns with its maker for as long as it runs. */
__attribute__((noinline)) int sg_bare(void *arg)
{
    const long n = reinterpret_cast<long>(arg);

    bare_begun = 1;
    for (int i = 0; i < ITERATIONS; i++) {
        sink += syscall(SYS_getpid) + n;
        sched_yield();
    }
    return 0;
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
        while (bare_tid) {
            sched_yield();
        }
        bares += bare_begun;
    }
}

/* PLAN 02 §3.1: "the stretch before the fault is emitted at the fault, the handler's blocks
 * follow at depth +1 under the same thread, and the resumption is a continuation." */
__attribute__((noinline)) void sg_touch(volatile char *p, long page)
{
    for (long i = 0; i < PAGES; i++) {
        p[i * page] = static_cast<char>(i);
    }
}

/* A turn the other program took: it alone answers with the byte after the one asked. */
__attribute__((noinline)) void sg_took()
{
    turns += 1;
}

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

static void sg_turns(int ask, int answer)
{
    for (int i = 0; i < TURNS; i++) {
        if (sg_turn(ask, answer, static_cast<char>(i))) {
            sg_took();
        }
    }
}

/* PLAN 02 §5.2: "So a stack switch in user mode (user-level threads, fibers, `longjmp`) changes
 * no thread, and a thread whose stack migrated is simply resumed at its new stack pointer"
 * The handler that runs on the stack the program gives the kernel for it.  It calls nothing and
 * keeps nothing, so it spins at the stack pointer the kernel entered it at, and the interrupt
 * that takes the processor from the first thread to run it enters the kernel there. */
__attribute__((noinline)) void sg_on_stack(int)
{
    on_stack = on_stack + 1;
    while (!left_stack) {
    }
}

/* The first thread leaves the handler this one interrupts, and the stack with it, for good: no
 * return to user is ever made at the stack pointer that handler was interrupted at. */
static void sg_leave(int)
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

/* A thread the stack is handed to.  The kernel builds the handler's frame where it built the
 * first thread's, so this thread returns to user at the stack pointer that thread's entry was
 * left at, having entered the kernel elsewhere: the first of them with the signal it raised
 * itself held until its wait, no switch between; the others out of the wait, switched in once
 * the starter sends it. */
__attribute__((noinline)) void *sg_stack_user(void *arg)
{
    const long n = reinterpret_cast<long>(arg);
    sigset_t held, before;

    sg_stack(0);
    sigemptyset(&held);
    sigaddset(&held, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &held, &before);
    for (int i = 0; i < ITERATIONS; i++) {
        sink += syscall(SYS_getpid) + n;
    }
    if (n == 0) {
        raise(SIGUSR2);
    } else {
        waiting = 1;
    }
    sigsuspend(&before);
    for (int i = 0; i < ITERATIONS; i++) {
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

/* PLAN 02 §5.1: "An unreadable marker page gates the context off until the next address-space
 * event; residency of the marker page is the user's contract"
 * The marker's page stays resident, and the kernel still withholds its translation: Linux ages
 * a page by clearing the accessed state of its leaf, on MIPS the leaf's valid bit, and the
 * page's next access sets it again, through a fault where the processor does not itself.  No
 * access is made to the marker's page here.  A byte of each of SPREAD pages is read first, so
 * that no translation made before is left in a TLB the kernel does not flush as it ages (MIPS
 * keeps 64 entries): what the marker's page then has is the aged leaf alone. */
static bool sg_age(long page)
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
__attribute__((noinline)) void sg_aged()
{
    aged = aged + 1;
}

/* The handlers of the signals the program takes: the ones it raises itself and is sent, the one
 * that makes it leave a wait, and the one it takes on a stack of its own making. */
static void sg_handlers()
{
    struct sigaction sa = {};

    sa.sa_handler = sg_on_signal;
    sigaction(SIGUSR1, &sa, nullptr);
    sa.sa_handler = sg_leave;
    sigaction(SIGURG, &sa, nullptr);
    sa.sa_handler = sg_on_stack;
    sa.sa_flags = SA_ONSTACK;
    sigaction(SIGUSR2, &sa, nullptr);
}

/* PLAN 02 §7.2: "The tracer's own cost, instrumentation and excursions alike, shifts
 * guest-visible time as little as possible, and the remaining shift is measured and reported"
 * The guest time the window takes, by the program's own clock: read where the window has
 * opened, and the difference printed before it closes, inside it, since END ends a traced
 * run. */
static struct timespec opened;

static void sg_opened()
{
    clock_gettime(CLOCK_MONOTONIC, &opened);
}

static void sg_closing()
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    std::printf("SYSTEM_GUEST_WINDOW ns=%lld\n",
                (now.tv_sec - opened.tv_sec) * 1000000000LL + now.tv_nsec - opened.tv_nsec);
    std::fflush(stdout);
}

int main(int argc, char **argv)
{
    pthread_t t[WORKERS];
    const long page = sysconf(_SC_PAGESIZE);

    if (argc != 3) {
        return 2;
    }
    /* Either program makes the two pipes, whichever comes first, and both open them in one
     * order: each open waits for the other program's. */
    mkfifo(argv[1], 0600);
    mkfifo(argv[2], 0600);
    const int ask = open(argv[1], O_WRONLY);
    const int answer = open(argv[2], O_RDONLY);

    starter = pthread_self();
    sg_handlers();
    start_marker();
    sg_opened();
    for (long i = 0; i < 2000; i++) {
        sink += i * 3;
    }
    void *p = mmap(nullptr, PAGES * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                   -1, 0);
    if (p != MAP_FAILED) {
        sg_touch(static_cast<char *>(p), page);
    }
    for (int i = 0; i < 20; i++) {
        sink += syscall(SYS_getpid);
    }
    for (int i = 0; i < SIGNALS; i++) {
        raise(SIGUSR1);
    }
    sg_turns(ask, answer);
    for (int wave = 0; wave < WAVES; wave++) {
        for (long i = 0; i < WORKERS; i++) {
            pthread_create(&t[i], nullptr, sg_worker, reinterpret_cast<void *>(i));
        }
        for (pthread_t worker : t) {
            pthread_join(worker, nullptr);
        }
    }
    // PLAN 04 §4.2: "a marked guest process under each `*-softmmu` target: content gate, thread
    // naming across `clone`/`exec`/signals, fault continuations, `interrupts=0/1`"
    sg_bares();
    sg_stacks();
    if (sg_age(page) && sg_turn(ask, answer, TURNS)) {
        sg_aged();
    }
    sg_closing();
    end_marker();
    std::printf("SYSTEM_GUEST signals=%d mapped=%d turns=%d stacks=%d aged=%d bares=%d "
                "sink=%ld\n", signals, p != MAP_FAILED, turns, on_stack, aged, bares, sink);
    return 0;
}
