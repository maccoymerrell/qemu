/*
 * ChampSim Tracer validator: the marked program of the device-request cells
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Three threads of one program, each kept to a processor, write and read a disk between START and
 * END, each at blocks of its own.  A call is direct (O_DIRECT) and waits for its request, so the
 * device is handed each request inside the system call of the thread that made it.  Each thread
 * runs the function named for it (dg_who0, dg_who1, dg_who2) ahead of its requests: a trace says
 * which thread is which by the code it ran.  The first thread ends with a flush of the disk.
 *
 * A fourth thread is made ahead of START and waits in the kernel for a pipe's bytes, which it is
 * to move to the disk in that one call (splice): the first thread writes them once the others are
 * done, so the fourth makes its request from kernel work that began before the window did.  It
 * runs dg_who3 when the call returns.
 *
 * One request more is handed to the kernel's asynchronous interface (io_uring) and told to be
 * made off the calling thread: the kernel begins a worker thread for it, which makes the request
 * before anything has said which thread it is, and never runs a line of the program.
 *
 * The build gives the two marker sequences as assembler macros (markers.inc), what they clobber
 * as MARK_CLOBBER, the requests of a thread in each direction as REQUESTS, their bytes as BYTES,
 * and the first thread's first block as FIRST_BLOCK: thread k is at FIRST_BLOCK * (k + 1), each
 * request STRIDE blocks behind the last.  The fourth thread's one request is at
 * FIRST_BLOCK * (THREADS + 1) and the worker's at FIRST_BLOCK * (THREADS + 2).
 * PLAN 04 §7: "devio owners exact or absent, never positional"
 */
#include <fcntl.h>
#include <linux/io_uring.h>
#include <pthread.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

asm(".include \"markers.inc\"");

#define APART __attribute__((noinline, noclone))

namespace {

const int THREADS = 3;

volatile unsigned long dg_sink;

struct Work {
    int fd;
    int who;
    long cpus;
    int from;
};

[[noreturn]] void fail(const char *what)
{
    std::printf("DEVIO_GUEST: failed %s\n", what);
    std::fflush(stdout);
    std::exit(1);
}

} // namespace

APART void start_marker()
{
    asm volatile("START_SEQ" ::: MARK_CLOBBER, "memory");
}

APART void end_marker()
{
    asm volatile("END_SEQ" ::: MARK_CLOBBER, "memory");
}

APART void dg_who0()
{
    dg_sink = dg_sink + 1;
}

APART void dg_who1()
{
    dg_sink = dg_sink + 2;
}

APART void dg_who2()
{
    dg_sink = dg_sink + 3;
}

APART void dg_who3()
{
    dg_sink = dg_sink + 4;
}

namespace {

// PLAN 02 §5.5: "attributed to the thread whose store published it"
void kept_to(const Work &work)
{
    cpu_set_t set;

    CPU_ZERO(&set);
    CPU_SET(work.who % work.cpus, &set);
    if (sched_setaffinity(0, sizeof(set), &set)) {
        fail("thread");
    }
}

void *requests(void *arg)
{
    static void (*const who[THREADS])() = { dg_who0, dg_who1, dg_who2 };
    const Work &work = *static_cast<const Work *>(arg);
    void *page;

    kept_to(work);
    if (posix_memalign(&page, BYTES, BYTES)) {
        fail("page");
    }
    who[work.who]();
    for (int i = 0; i < REQUESTS; i++) {
        off_t at = static_cast<off_t>(FIRST_BLOCK * (work.who + 1) + STRIDE * i) * 512;

        std::memset(page, 'a' + work.who, BYTES);
        if (pwrite(work.fd, page, BYTES, at) != BYTES || pread(work.fd, page, BYTES, at) != BYTES) {
            fail("request");
        }
    }
    return nullptr;
}

// PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
void *moved(void *arg)
{
    const Work &work = *static_cast<const Work *>(arg);
    off64_t at = static_cast<off64_t>(FIRST_BLOCK * (work.who + 1)) * 512;

    kept_to(work);
    if (splice(work.from, nullptr, work.fd, &at, BYTES, 0) != BYTES) {
        fail("splice");
    }
    dg_who3();
    return nullptr;
}

// The kernel's asynchronous interface with room for one request: its descriptor, the request's
// entry, where the queue's tail and its one slot are, and where the result is written.
struct Ring {
    int fd;
    io_uring_sqe *entry;
    unsigned *tail;
    unsigned *slot;
    io_uring_cqe *done;
};

Ring ring_made()
{
    const int prot = PROT_READ | PROT_WRITE, how = MAP_SHARED | MAP_POPULATE;
    io_uring_params p;

    std::memset(&p, 0, sizeof(p));
    int fd = syscall(SYS_io_uring_setup, 1, &p);
    if (fd < 0) {
        fail("ring");
    }
    void *sq = mmap(nullptr, p.sq_off.array + p.sq_entries * sizeof(unsigned), prot, how, fd,
                    IORING_OFF_SQ_RING);
    void *cq = mmap(nullptr, p.cq_off.cqes + p.cq_entries * sizeof(io_uring_cqe), prot, how, fd,
                    IORING_OFF_CQ_RING);
    void *entries = mmap(nullptr, p.sq_entries * sizeof(io_uring_sqe), prot, how, fd,
                         IORING_OFF_SQES);
    if (sq == MAP_FAILED || cq == MAP_FAILED || entries == MAP_FAILED) {
        fail("ring's memory");
    }
    return Ring{ fd, static_cast<io_uring_sqe *>(entries),
                 reinterpret_cast<unsigned *>(static_cast<char *>(sq) + p.sq_off.tail),
                 reinterpret_cast<unsigned *>(static_cast<char *>(sq) + p.sq_off.array),
                 reinterpret_cast<io_uring_cqe *>(static_cast<char *>(cq) + p.cq_off.cqes) };
}

// One write the kernel is told to make off this thread, and the wait for its result.
// PLAN 02 §5.2: "Kernel work that reaches no return to user is a thread of its own."
void handed(const Ring &ring, int fd, void *page)
{
    io_uring_sqe &entry = *ring.entry;

    std::memset(&entry, 0, sizeof(entry));
    entry.opcode = IORING_OP_WRITE;
    entry.flags = IOSQE_ASYNC;
    entry.fd = fd;
    entry.addr = reinterpret_cast<unsigned long>(page);
    entry.len = BYTES;
    entry.off = static_cast<unsigned long long>(FIRST_BLOCK * (THREADS + 2)) * 512;
    *ring.slot = 0;
    __atomic_store_n(ring.tail, 1u, __ATOMIC_RELEASE);
    if (syscall(SYS_io_uring_enter, ring.fd, 1, 1, IORING_ENTER_GETEVENTS, nullptr, 0) != 1 ||
        ring.done->res != BYTES) {
        fail("worker");
    }
}

} // namespace

int main(int argc, char **argv)
{
    int fd = argc > 1 ? open(argv[1], O_RDWR | O_DIRECT) : -1;
    Work work[THREADS + 1];
    pthread_t thread[THREADS + 1];
    int ends[2];
    void *page;

    if (fd < 0 || pipe(ends) || posix_memalign(&page, BYTES, BYTES)) {
        fail("open");
    }
    for (int k = 0; k <= THREADS; k++) {
        work[k] = Work{ fd, k, sysconf(_SC_NPROCESSORS_ONLN), ends[0] };
    }
    std::memset(page, 'a' + THREADS, BYTES);
    const Ring ring = ring_made();
    // The fourth thread is in its call, waiting, well before the window opens.
    if (pthread_create(&thread[THREADS], nullptr, moved, &work[THREADS]) || sleep(2)) {
        fail("wait");
    }
    start_marker();
    for (int k = 1; k < THREADS; k++) {
        if (pthread_create(&thread[k], nullptr, requests, &work[k])) {
            fail("create");
        }
    }
    requests(&work[0]);
    for (int k = 1; k < THREADS; k++) {
        pthread_join(thread[k], nullptr);
    }
    if (write(ends[1], page, BYTES) != BYTES || pthread_join(thread[THREADS], nullptr)) {
        fail("pipe");
    }
    handed(ring, fd, page);
    if (fsync(fd)) {
        fail("flush");
    }
    std::printf("DEVIO_GUEST: done %ld\n", work[0].cpus);
    std::fflush(stdout);
    end_marker();
    return 0;
}
