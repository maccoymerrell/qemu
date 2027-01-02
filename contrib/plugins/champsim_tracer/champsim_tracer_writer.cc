/*
 * PLAN 04 §1.1: "`champsim_tracer_writer.{h,cc}` | T9 writer | bounded queue, writer thread,
 * container (ustar) assembly, compressor"
 *
 * ChampSim Tracer, part T9: the writer
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// The writer takes members' bytes off the vCPU threads and lays them into the segment's
// container.  Every write runs on the writer thread; the producers only queue.
// PLAN 04 §3.11: "One writer thread per segment; a bounded SPSC queue of buffers;
// `write(member, buf)` blocks when full"
//
// What the writer holds open, it holds from the moment it is made and out of the guest's way.
// In user mode a guest's descriptors are the emulator's own, each the lowest number free: a
// number the writer took while the guest ran would be a number the guest was not given, and
// which one would be the writer thread's timing; and what sits among the guest's numbers the
// guest can close, or put its own in the place of.  So the container, the spools and the
// compressors' pipes are opened where the writer is made (on the thread that opens the
// segment, which runs no guest code meanwhile) and handed at once to the emulator to hold,
// at the top of the process's numbers and out of the guest's reach.  The writer thread opens
// nothing: at the close a spool is read back through the descriptor it was made with.  A
// compressor is no child of this process, so a guest's wait() never finds one.
// PLAN 02 §9.5: "The only channels through which the host reaches the trace are the measured
// time shift (§7.2), the interleaving of parallel vCPUs, and the opt-in wall-clock dead latch
// (§8.5)."
// PLAN 01 §3.7: "A region's trace is byte-identical whether traced alone or as one of N."
//
// The body streams straight into the container from its first byte.  Every other member's
// bytes arrive while the body is still open, so each goes to a spool file beside the
// container and is placed after the body at finish.
// PLAN format §1: "The body is always written first so that header finalisation can include
// the final template count."
// PLAN format §f: "written beside the body and placed second in the archive (body, templates,
// header, mappings)"
// PLAN format §f: "The memory limit on wrong-path-minted templates drops a written template's
// content from memory and keeps only its id, so the member must already hold it."

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <thread>

#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "champsim_tracer_writer.h"

namespace champsim_tracer {

namespace {

// PLAN format §1.1: "Treat the ``.cst`` file as an opaque POSIX ustar archive (512-byte
// header per member, zero-padded to 512-byte boundaries, two trailing zero blocks at end)."
const size_t BLOCK = 512;
const size_t QUEUE_DEPTH = 64;
// A member's bytes go to the writer thread a run of this many at a time: a record handed over
// on its own costs the thread a wake and the sink a write of its own.
// PLAN 01 §3.12: "A tracer that takes hours for a meaningful region is unusable"
const size_t RUN_BYTES = 64 * 1024;

const char *const MEMBER_NAMES[MEMBER_COUNT] = { "body", "templates", "header", "mappings" };

// PLAN format §1: "the writer streams each member's bytes through that command and renames
// the in-archive member to match the resulting payload"
// The suffixes are the ones a reader knows how to undo (format Step 1.3).
struct Codec {
    const char *program;
    const char *suffix;
};

const Codec CODECS[] = {
    { "zstd", ".zst" }, { "xz", ".xz" }, { "gzip", ".gz" }, { "bzip2", ".bz2" },
    { "lz4", ".lz4" },
};

std::string suffix_of(const std::string &compress)
{
    size_t begin = compress.find_first_not_of(" \t");
    std::string program;

    if (begin == std::string::npos) {
        return "";
    }
    program = compress.substr(begin, compress.find_first_of(" \t", begin) - begin);
    program = program.substr(program.rfind('/') == std::string::npos ? 0 :
                              program.rfind('/') + 1);
    for (const Codec &codec : CODECS) {
        if (program == codec.program) {
            return codec.suffix;
        }
    }
    refuse("compress=`%s`: a reader undoes zstd, xz, gzip, bzip2 or lz4, not `%s`",
           compress.c_str(), program.c_str());
}

// A path as one word of a shell command.
std::string quoted(const std::string &path)
{
    std::string out = "'";

    for (char c : path) {
        out += c == '\'' ? std::string("'\\''") : std::string(1, c);
    }
    return out + "'";
}

// `fd` handed to the emulator to hold: in user mode it is moved to the highest descriptor
// number free, which is from then on none of the guest's; in system mode it stays.  -1 with
// errno when `fd` is none or cannot be held: it is not kept where it was, and the caller
// reports it as it does a file that could not be opened.  A held descriptor is closed by
// qemu_plugin_release_fd.
// PLAN 02 §9.5: "The only channels through which the host reaches the trace are the measured
// time shift (§7.2), the interleaving of parallel vCPUs, and the opt-in wall-clock dead latch
// (§8.5)."
// PLAN 02a §10: "the environment the guest sees is the user's, not the harness's"
int aside(int fd)
{
    return fd < 0 ? -1 : qemu_plugin_hold_fd(fd);
}

// The descriptor a compressor's shell writes the command's exit status to.
const int STATUS_FD = 3;

// What starts a compressor: a go-between, which starts the shell and ends.  Both run in the
// writer's memory, the caller held meanwhile as by vfork, so they call only what a signal
// handler may.
struct Spawn {
    const char *script;
    int input;                  // the pipe's end the compressor reads
    int status;                 // the pipe's end the shell writes the status to
    char *shell_stack;          // the top of the stack the shell's process starts on
};

int shell_child(void *arg)
{
    const Spawn *spawn = static_cast<const Spawn *>(arg);
    const char *const argv[] = { "sh", "-c", spawn->script, nullptr };

    // The input first: its end may sit at the status's number.  A status end that sits
    // there already only has to outlive the exec.
    if (dup2(spawn->input, STDIN_FILENO) >= 0 &&
        (spawn->status == STATUS_FD ? fcntl(STATUS_FD, F_SETFD, 0) == 0
                                    : dup2(spawn->status, STATUS_FD) >= 0)) {
        execve("/bin/sh", const_cast<char *const *>(argv), environ);
    }
    _exit(127);
}

int go_between(void *arg)
{
    const Spawn *spawn = static_cast<const Spawn *>(arg);
    pid_t shell = clone(shell_child, spawn->shell_stack, CLONE_VM | CLONE_VFORK | SIGCHLD, arg);

    _exit(shell < 0 ? 1 : 0);
}

// One member while it receives bytes.  The body is the container's first member always; each
// other member exists in the container exactly when it received a write.
// PLAN format §1: "The body is always written first so that header finalisation can include
// the final template count."
struct Sink {
    bool written = false;
    int status_fd = -1;         // where a compressor's exit status arrives, when compressing
    int fd = -1;                // where the writer puts the bytes
    std::string spool;          // every member but the body
    int spool_fd = -1;          // the spool itself: read back at the close
    uint64_t header_at = 0;     // the body: offset of its reserved header
};

struct Item {
    bool finish = false;
    Member member = Member::BODY;
    Buffer buf;
};

// ustar numeric field: octal, or GNU base-256 when the value does not fit in octal.
// PLAN 01 §3.12: "The body **streams to disk** as records are produced and is never buffered
// whole in memory."
void put_number(uint8_t *field, size_t width, uint64_t value)
{
    if (value < (uint64_t(1) << (3 * (width - 1)))) {
        std::snprintf(reinterpret_cast<char *>(field), width, "%0*llo", int(width - 1),
                      static_cast<unsigned long long>(value));
        return;
    }
    std::memset(field, 0, width);
    field[0] = 0x80;
    for (size_t i = width - 1; i > 0 && value; i--, value >>= 8) {
        field[i] = uint8_t(value);
    }
}

void ustar_header(uint8_t *h, const std::string &name, uint64_t size)
{
    unsigned int sum = 0;

    std::memset(h, 0, BLOCK);
    std::memcpy(h, name.c_str(), std::min<size_t>(name.size(), 99));
    put_number(h + 100, 8, 0644);
    put_number(h + 108, 8, 0);
    put_number(h + 116, 8, 0);
    put_number(h + 124, 12, size);
    put_number(h + 136, 12, 0);
    std::memset(h + 148, ' ', 8);
    h[156] = '0';
    std::memcpy(h + 257, "ustar", 6);
    std::memcpy(h + 263, "00", 2);
    for (size_t i = 0; i < BLOCK; i++) {
        sum += h[i];
    }
    std::snprintf(reinterpret_cast<char *>(h + 148), 8, "%06o", sum);
    h[155] = ' ';
}

} // namespace

// PLAN 04 §3.11: "for each member the writer reserves the 512-byte header, streams the
// (compressed) bytes, and at `finish` seeks back to patch the size and checksum"
struct Writer::Impl {
    std::string path;           // <name>.cst
    std::string compress;
    std::string suffix;
    int archive = -1;
    Sink sinks[MEMBER_COUNT];

    std::mutex lock;
    std::condition_variable not_full;
    std::condition_variable not_empty;
    std::deque<Item> queue;
    Buffer gathered[MEMBER_COUNT];  // each member's bytes not queued yet: the run in the making
    std::string first_error;
    // Whether there is a first error: asked by the producer at every push, so not under the lock.
    // PLAN 03 §T9: "a write error is reported and closes the segment with that error as its reason"
    std::atomic<bool> lost{ false };
    bool finished = false;
    std::thread thread;

    bool failed();
    void fail(const std::string &what);
    void run();
    Item pop();
    bool queue_run(std::unique_lock<std::mutex> &guard, Member member);
    void put(Member member, const Buffer &buf);
    bool open_sink(Member member);
    bool start_compressor(Sink &sink, const std::string &command, const char *what);
    void put_bytes(int fd, const uint8_t *bytes, size_t n, const char *what);
    bool close_sink(Member member);
    void close_body();
    void place(Member member);
    void patch(uint64_t at, Member member, uint64_t size);
    uint64_t pad_to_block();
    void close_all();
};

bool Writer::Impl::failed()
{
    return lost;
}

// PLAN 02 §8.6: "a write that fails (a full filesystem, a compressor that exits) is reported"
void Writer::Impl::fail(const std::string &what)
{
    std::lock_guard<std::mutex> guard(lock);

    if (first_error.empty()) {
        first_error = path + ": " + what;
        lost = true;
        std::fprintf(stderr, "champsim_tracer: write error: %s\n", first_error.c_str());
    }
}

Item Writer::Impl::pop()
{
    std::unique_lock<std::mutex> guard(lock);
    Item item;

    not_empty.wait(guard, [this] { return !queue.empty(); });
    item = std::move(queue.front());
    queue.pop_front();
    not_full.notify_one();
    return item;
}

// The thread runs with every signal blocked (see Writer::Writer), so a compressor that exits
// or a file past its size limit comes back as a failed write, never as a signal.
void Writer::Impl::run()
{
    for (;;) {
        Item item = pop();

        if (item.finish) {
            close_all();
            return;
        }
        if (!failed()) {
            put(item.member, item.buf);
        }
    }
}

void Writer::Impl::put_bytes(int fd, const uint8_t *bytes, size_t n, const char *what)
{
    while (n > 0) {
        ssize_t done = ::write(fd, bytes, n);

        if (done < 0 && errno == EINTR) {
            continue;
        }
        if (done <= 0) {
            fail(std::string("short write of the ") + what + ": " +
                 std::strerror(done < 0 ? errno : ENOSPC));
            return;
        }
        bytes += done;
        n -= size_t(done);
    }
}

// The compressor is started as popen starts one (the shell, the command, a pipe to its
// input), by hand, for two things popen does not do.  The writer's ends of the pipes are
// handed to the emulator to hold.  And the compressor is no child of this process: a child is
// what a guest's wait() finds (a guest with none of its own would wait for the compressors,
// which end when the trace is closed) and what sends the guest SIGCHLD when it ends.  A child
// whose end raises no signal is passed over by a wait that does not ask for such children,
// but the kernel makes a child that execs an ordinary one again; so a go-between that never
// execs starts the shell and ends, here, before the guest runs again, the shell is left to
// the system's reaper, and the command's exit status comes back through a pipe the shell
// writes it to.
// PLAN 04 §3.11: "one `popen` per member; the command's exit status is checked at `finish`"
// PLAN 02a §10: "the environment the guest sees is the user's, not the harness's"
bool Writer::Impl::start_compressor(Sink &sink, const std::string &command, const char *what)
{
    // the two processes' stacks until the shell execs, which the caller is held for
    std::vector<char> stacks(2 << 16);
    std::string script = command + "\necho $? >&" + std::to_string(STATUS_FD) + "\n";
    Spawn spawn = { script.c_str(), -1, -1, stacks.data() + stacks.size() / 2 };
    int input[2] = { -1, -1 };
    int status[2] = { -1, -1 };
    int ended = -1;
    pid_t between = -1;

    if (pipe2(input, O_CLOEXEC) == 0 && pipe2(status, O_CLOEXEC) == 0) {
        spawn.input = input[0];
        spawn.status = status[1];
        between = clone(go_between, stacks.data() + stacks.size(), CLONE_VM | CLONE_VFORK,
                        &spawn);
    }
    while (between > 0 && waitpid(between, &ended, __WCLONE) < 0 && errno == EINTR) {
    }
    close(input[0]);
    close(status[1]);
    sink.fd = aside(input[1]);
    sink.status_fd = aside(status[0]);
    if (ended != 0 || sink.fd < 0 || sink.status_fd < 0) {
        fail(std::string("cannot start the compressor of the ") + what);
        return false;
    }
    return true;
}

// A member's sink: the container itself for the body, a spool beside it for every other
// member, and in front of either the user's compressor when there is one.
// PLAN 03 §T9: "the compressor command is applied per member"
bool Writer::Impl::open_sink(Member member)
{
    Sink &sink = sinks[unsigned(member)];
    const char *what = MEMBER_NAMES[unsigned(member)];
    std::string target = path;

    if (member == Member::BODY) {
        uint8_t zero[BLOCK] = {};

        sink.header_at = uint64_t(lseek(archive, 0, SEEK_END));
        put_bytes(archive, zero, BLOCK, "body's reserved header");
        sink.fd = archive;
    } else {
        // The spool is made here and held: written through where there is no compressor, and
        // read back through this descriptor at the close either way.
        sink.spool = path + "." + what + ".part";
        target = sink.spool;
        sink.spool_fd =
            aside(open(sink.spool.c_str(), O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0644));
        if (sink.spool_fd < 0) {
            fail("cannot create " + sink.spool + ": " + std::strerror(errno));
            return false;
        }
    }
    if (!compress.empty()) {
        std::string redirect = member == Member::BODY ? " >> " : " > ";

        return start_compressor(sink, compress + redirect + quoted(target), what);
    }
    if (member != Member::BODY) {
        sink.fd = sink.spool_fd;
    }
    return sink.fd >= 0;
}

// PLAN 04 §3.11: "for each member the writer reserves the 512-byte header, streams the
// (compressed) bytes, and at `finish` seeks back to patch the size and checksum"
void Writer::Impl::put(Member member, const Buffer &buf)
{
    Sink &sink = sinks[unsigned(member)];

    sink.written = true;
    put_bytes(sink.fd, buf.data(), buf.size(), MEMBER_NAMES[unsigned(member)]);
}

// PLAN 04 §3.11: "a non-zero status or a short write closes the segment with the write error
// as its reason and the run exits non-zero"
bool Writer::Impl::close_sink(Member member)
{
    Sink &sink = sinks[unsigned(member)];
    std::string what = std::string("the compressor of the ") + MEMBER_NAMES[unsigned(member)];
    char status[16] = {};
    size_t got = 0;
    ssize_t n = 1;
    int why = 0;

    // The pipe to a compressor is closed here; the container and a spool, at the end.
    if (sink.fd >= 0 && sink.fd != archive && sink.fd != sink.spool_fd &&
        qemu_plugin_release_fd(sink.fd) != 0) {
        fail(std::string("closing the ") + MEMBER_NAMES[unsigned(member)] + ": " +
             std::strerror(errno));
    }
    sink.fd = -1;
    if (sink.status_fd < 0) {
        return !failed();
    }
    // Its input is closed: the compressor reads to the end, writes what it has and ends; the
    // shell writes the status it ended with and ends too, which is the end of this pipe.  A
    // command killed by a signal has the shell's status for that, 128 and the signal.
    while (n != 0 && got < sizeof(status) - 1 && (n > 0 || errno == EINTR)) {
        n = read(sink.status_fd, status + got, sizeof(status) - 1 - got);
        got += n > 0 ? size_t(n) : 0;
    }
    why = errno;
    qemu_plugin_release_fd(sink.status_fd);
    sink.status_fd = -1;
    if (n < 0) {
        fail(what + ": " + std::strerror(why));
    } else if (got == 0) {
        fail(what + " ended without a status");
    } else if (std::atoi(status) != 0) {
        fail(what + " exited with status " + std::to_string(std::atoi(status)));
    }
    return !failed();
}

// Zero-fill the archive to the next block; returns the new end.
uint64_t Writer::Impl::pad_to_block()
{
    uint8_t zero[BLOCK] = {};
    off_t end = lseek(archive, 0, SEEK_END);

    if (end < 0) {
        fail(std::string("seek: ") + std::strerror(errno));
        return 0;
    }
    if (end % BLOCK) {
        put_bytes(archive, zero, BLOCK - size_t(end % BLOCK), "padding");
    }
    return uint64_t(end) + (BLOCK - uint64_t(end) % BLOCK) % BLOCK;
}

void Writer::Impl::patch(uint64_t at, Member member, uint64_t size)
{
    uint8_t header[BLOCK];
    std::string name = std::string(MEMBER_NAMES[unsigned(member)]) + ".cst" + suffix;

    ustar_header(header, name, size);
    if (pwrite(archive, header, BLOCK, off_t(at)) != ssize_t(BLOCK)) {
        fail("patching the header of " + name + ": " + std::strerror(errno));
    }
}

void Writer::Impl::close_body()
{
    Sink &sink = sinks[unsigned(Member::BODY)];
    off_t end;

    // The body's header was reserved when the writer was made: the body is always a member.
    // PLAN format §1: "The body is always written first so that header finalisation can include
    // the final template count."
    if (!close_sink(Member::BODY)) {
        return;
    }
    end = lseek(archive, 0, SEEK_END);
    if (end < 0) {
        fail(std::string("seek: ") + std::strerror(errno));
        return;
    }
    pad_to_block();
    patch(sink.header_at, Member::BODY, uint64_t(end) - sink.header_at - BLOCK);
}

// PLAN 04 §3.11: "members are written in the order body, templates, header, mappings"
void Writer::Impl::place(Member member)
{
    Sink &sink = sinks[unsigned(member)];
    uint8_t buf[1 << 16] = {};
    uint64_t at;
    uint64_t size = 0;
    ssize_t n = 0;

    if (!close_sink(member) || !sink.written) {
        return;
    }
    at = pad_to_block();
    put_bytes(archive, buf, BLOCK, "reserved header");
    // The spool is read back through the descriptor it was made with: nothing is opened here.
    if (lseek(sink.spool_fd, 0, SEEK_SET) != 0) {
        fail("rewinding " + sink.spool + ": " + std::strerror(errno));
        return;
    }
    while (!failed() && (n = read(sink.spool_fd, buf, sizeof(buf))) > 0) {
        put_bytes(archive, buf, size_t(n), MEMBER_NAMES[unsigned(member)]);
        size += uint64_t(n);
    }
    if (n < 0) {
        fail("reading " + sink.spool + ": " + std::strerror(errno));
    }
    pad_to_block();
    patch(at, member, size);
}

// A failure leaves the reserved headers unpatched and no end-of-archive blocks, so the file
// can never read as a complete container.
// PLAN 02 §8.6: "a trace that lost bytes never presents as complete"
void Writer::Impl::close_all()
{
    uint8_t zero[2 * BLOCK] = {};

    close_body();
    for (Member member : { Member::TEMPLATES, Member::HEADER, Member::MAPPINGS }) {
        if (!failed()) {
            place(member);
        } else {
            close_sink(member);
        }
    }
    if (!failed()) {
        put_bytes(archive, zero, sizeof(zero), "end-of-archive blocks");
    }
    if (archive >= 0 && qemu_plugin_release_fd(archive) != 0) {
        fail(std::string("closing the container: ") + std::strerror(errno));
    }
    archive = -1;
    for (Sink &sink : sinks) {
        if (sink.spool_fd >= 0 && qemu_plugin_release_fd(sink.spool_fd) != 0) {
            fail("closing " + sink.spool + ": " + std::strerror(errno));
        }
        sink.spool_fd = -1;
        if (!sink.spool.empty() && unlink(sink.spool.c_str()) != 0 && errno != ENOENT) {
            fail("removing " + sink.spool + ": " + std::strerror(errno));
        }
    }
}

// PLAN 04 §3.11: "`outfile` must therefore be a seekable file; a pipe is refused at install."
bool outfile_seekable(const std::string &path)
{
    struct stat st;

    if (stat(path.c_str(), &st) != 0) {
        return errno == ENOENT;
    }
    return S_ISREG(st.st_mode);
}

Writer::Writer(const std::string &name, const std::string &compress)
    : impl_(new Impl())
{
    sigset_t all;
    sigset_t was;

    impl_->path = name + ".cst";
    impl_->compress = compress;
    impl_->suffix = suffix_of(compress);
    // The compressors are started and the writer thread created with every signal blocked,
    // so no signal handler ever runs on that thread and a signal sent to the guest's process
    // group ends no compressor: the guest's signals stay the guest threads' to take, as
    // without the tracer.
    // PLAN 02 §9.5: "turning the wrong path on, `wpdepth`, host code size and host load change
    // nothing on the correct path"
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &was);
    impl_->archive =
        aside(open(impl_->path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644));
    if (impl_->archive < 0) {
        impl_->fail(std::string("cannot create the container: ") + std::strerror(errno));
    }
    for (unsigned int member = 0; member < MEMBER_COUNT && !impl_->failed(); member++) {
        impl_->open_sink(Member(member));
    }
    impl_->thread = std::thread([this] { impl_->run(); });
    pthread_sigmask(SIG_SETMASK, &was, nullptr);
}

Writer::~Writer()
{
    finish();
}

// Queue what is gathered of `member` as one run, waiting while the queue is full.  False once
// a write has failed: the run is dropped.
// PLAN 04 §3.11: "a bounded SPSC queue of buffers; `write(member, buf)` blocks when full"
bool Writer::Impl::queue_run(std::unique_lock<std::mutex> &guard, Member member)
{
    Buffer &run = gathered[unsigned(member)];

    not_full.wait(guard, [this] { return queue.size() < QUEUE_DEPTH; });
    if (!first_error.empty()) {
        run.clear();
        return false;
    }
    queue.push_back(Item{ false, member, std::move(run) });
    run.clear();
    not_empty.notify_one();
    return true;
}

// PLAN 04 §3.11: "`write(member, buf)` blocks when full (02 §8.6: a slow sink slows the run)"
bool Writer::write(Member member, const Buffer &buf)
{
    std::unique_lock<std::mutex> guard(impl_->lock);
    Buffer &run = impl_->gathered[unsigned(member)];

    if (!impl_->first_error.empty() || impl_->finished) {
        return false;
    }
    run.insert(run.end(), buf.begin(), buf.end());
    return run.size() < RUN_BYTES || impl_->queue_run(guard, member);
}

bool Writer::failed() const
{
    return impl_->failed();
}

std::string Writer::error() const
{
    std::lock_guard<std::mutex> guard(impl_->lock);

    return impl_->first_error;
}

std::string Writer::finish()
{
    {
        std::unique_lock<std::mutex> guard(impl_->lock);

        if (impl_->finished) {
            return impl_->first_error;
        }
        impl_->finished = true;
        // PLAN 02 §8.6: "a trace that lost bytes never presents as complete"
        for (unsigned int member = 0; member < MEMBER_COUNT; member++) {
            if (!impl_->gathered[member].empty()) {
                impl_->queue_run(guard, Member(member));
            }
        }
        impl_->queue.push_back(Item{ true, Member::BODY, {} });
        impl_->not_empty.notify_one();
    }
    impl_->thread.join();
    return error();
}

} // namespace champsim_tracer
