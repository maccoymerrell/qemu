/*
 * ChampSim Tracer offline tools: cst_audit
 *
 * Copyright (c) 2026 Maccoy Merrell
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// cst_audit prints where a trace's bytes go: per member and per budget slot, the bytes and their
// share of the member and of the container's payload.  It only prints: cst_reader.h, the one
// reading of the wire, charges every byte it reads to exactly one slot.
// PLAN 04 §4.2: "**`cst_audit`** (new): byte budget by section, rolling up to 100 %."
// PLAN 03 §T11: "consume the container; they never run in-process"
// PLAN 04 §0.4: "C++17, one translation unit per part, no C TUs beyond QEMU's own"

#include <csignal>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

#include "cst_reader.h"

namespace {

// One member: its size in the archive, its decompressed size, and its slots.
struct MemberBudget {
    uint64_t archive = 0;
    uint64_t data = 0;
    std::vector<std::pair<std::string, uint64_t>> slots;
};

// PLAN 04 §4.2: "**`cst_audit`** (new): byte budget by section, rolling up to 100 %."
class Audit final : public cst::Visitor {
public:
    void member(const cst::Member &m, uint64_t data_size) override
    {
        members_[m.name].archive = m.size;
        members_[m.name].data = data_size;
    }

    void budget(const std::string &member, const std::string &slot, uint64_t n) override
    {
        members_[member].slots.push_back({slot, n});
    }

    // PLAN format §5.2: "the executions it then performs are reported by the
    // impossible-attribution oracle"
    void entry(const cst::EntryView &e) override { over_.entry(e); }

    // Print the oracle's finding; false when an execution passed what its template states.
    bool attributed() const { return over_.report(stdout); }

    // Print the table; false when a member's slots do not sum to its size.
    bool report() const
    {
        uint64_t payload = 0;
        uint64_t counted = 0;
        for (const auto &m : members_) {
            payload += m.second.data;
        }
        bool whole = !members_.empty();
        for (const auto &m : members_) {
            uint64_t sum = print_member(m.first, m.second, payload);
            counted += sum;
            if (sum != m.second.data) {
                whole = false;
                std::printf("SHORT: member %s: %llu of %llu bytes accounted for\n",
                            m.first.c_str(), (unsigned long long)sum,
                            (unsigned long long)m.second.data);
            }
        }
        std::printf("container payload %llu bytes, %llu accounted for (%.2f %%)\n",
                    (unsigned long long)payload, (unsigned long long)counted,
                    pct(counted, payload));
        std::printf("every byte of every member accounted for: %s\n", whole ? "yes" : "NO");
        return whole;
    }

private:
    // Rounded down, so a share short of the whole never prints as 100.00.
    static double pct(uint64_t part, uint64_t whole)
    {
        if (!whole) {
            return 0.0;
        }
        unsigned __int128 hundredths = (unsigned __int128)part * 10000 / whole;
        return (double)(uint64_t)hundredths / 100.0;
    }

    // PLAN 04 §4.2: "**`cst_audit`** (new): byte budget by section, rolling up to 100 %."
    static uint64_t print_member(const std::string &name, const MemberBudget &m,
                                 uint64_t payload)
    {
        uint64_t sum = 0;
        std::printf("member %s: %llu bytes decompressed, %llu in the archive\n", name.c_str(),
                    (unsigned long long)m.data, (unsigned long long)m.archive);
        std::printf("  %-28s %12s %9s %9s\n", "slot", "bytes", "% member", "% payload");
        for (const auto &s : m.slots) {
            sum += s.second;
            std::printf("  %-28s %12llu %8.2f%% %8.2f%%\n", s.first.c_str(),
                        (unsigned long long)s.second, pct(s.second, m.data),
                        pct(s.second, payload));
        }
        std::printf("  %-28s %12llu %8.2f%% %8.2f%%\n", "total", (unsigned long long)sum,
                    pct(sum, m.data), pct(sum, payload));
        return sum;
    }

    std::map<std::string, MemberBudget> members_;
    cst::OverMax over_;
};

} // namespace

// Exit 0 when every byte is accounted for and no execution made more accesses than its
// template states, 1 when a member is short, an execution did, or the trace is malformed
// (cst_reader.h rejects it with its cause), 2 on usage or I/O.
// PLAN validation §3: "every reachable instruction has a word and an operand row; `cst_decode`
// round trip; `cst_audit` 100 %"
int main(int argc, char **argv)
{
    cst::tool_name() = "cst_audit";
    if (argc != 2 || argv[1][0] == '-') {
        std::fputs("usage: cst_audit TRACE.cst\n", stderr);
        return 2;
    }
    std::signal(SIGPIPE, SIG_IGN);
    Audit audit;
    cst::Reader reader(argv[1], audit, false);
    reader.run();
    bool whole = audit.report();
    bool attributed = audit.attributed();
    if (std::fflush(stdout) != 0) {
        return 2;
    }
    return whole && attributed ? 0 : 1;
}
