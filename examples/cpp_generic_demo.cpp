// TiT B-core Generic Dual-Rail Demo (No .TiTF Required — Plain C++17 Lambdas)
// Copyright (c) 2026 ALAB / Eddy. Dual-Licensed: AGPL-3.0 OR Commercial.
//
// Shows how any macOS Apple Silicon (or Linux) developer can split their own C++
// workload directly across E-Cores (Guard/Filter) and P-Cores (Heavy Compute).

#include "tit_bcore_generic.hpp"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <vector>

struct Request {
    int32_t value;
    bool    has_pii;

    bool operator==(const Request& o) const {
        return value == o.value && has_pii == o.has_pii;
    }
};

// Heavy deterministic compute that only runs on P-Cores (+1 Rail)
static uint64_t heavy_compute(int32_t v) {
    uint64_t acc = static_cast<uint64_t>(v) + 1;
    for (int k = 0; k < 200; ++k) {
        acc = (acc * 6364136223846793005ULL + 1442695040888963407ULL) ^ (acc >> 17);
    }
    return acc;
}

static void run_case(
    tit::GenericDualRail<Request, uint64_t>& engine,
    const char* label,
    const std::vector<Request>& batch,
    bool enable_zskip)
{
    auto pre = engine.stats();
    auto t0 = std::chrono::steady_clock::now();
    auto out = engine.execute_batch(batch, enable_zskip);
    auto t1 = std::chrono::steady_clock::now();
    auto post = engine.stats();

    size_t ok = 0;
    for (size_t i = 0; i < batch.size(); ++i) {
        if (batch[i].has_pii || batch[i].value < 0) {
            if (out[i].verdict == tit::GuardVerdict::Veto && out[i].value == 0) ++ok;
        } else {
            if (out[i].verdict != tit::GuardVerdict::Veto &&
                out[i].value == heavy_compute(batch[i].value)) ++ok;
        }
    }

    double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    std::printf("  %-26s | %5zu items | %6.2f ms | E-Guard=%5llu | Veto=%5llu | ZSkip=%5llu | P-Action=%5llu | parity=%zu/%zu\n",
                label, batch.size(), ms,
                static_cast<unsigned long long>(post.guard_runs - pre.guard_runs),
                static_cast<unsigned long long>(post.veto_cuts - pre.veto_cuts),
                static_cast<unsigned long long>(post.zero_skips - pre.zero_skips),
                static_cast<unsigned long long>(post.action_runs - pre.action_runs),
                ok, batch.size());
}

int main() {
    // 1. E-Core Guard (-1 Rail): fast validation & PII rejection
    auto guard_fn = [](const Request& req) -> tit::GuardVerdict {
        if (req.has_pii || req.value < 0) return tit::GuardVerdict::Veto;
        return tit::GuardVerdict::Pass;
    };

    // 2. P-Core Action (+1 Rail): heavy compute on clean inputs only
    auto action_fn = [](const Request& req) -> uint64_t {
        return heavy_compute(req.value);
    };

    tit::GenericDualRail<Request, uint64_t> engine(guard_fn, action_fn);
    auto st = engine.stats();
    std::printf("=== TiT B-core Generic C++17 Demo (lanes=%u, QoS=%uE/%uP) ===\n",
                st.lanes, st.e_qos_ok, st.p_qos_ok);

    std::vector<Request> s1(2000), s2(2000), s3(2000);
    for (size_t i = 0; i < 2000; ++i) {
        s1[i] = {static_cast<int32_t>(i + 1), false};              // 100% clean
        s2[i] = {static_cast<int32_t>(i + 1), (i % 5 != 0)};       // 80% PII vetoed at E-Core
        s3[i] = {(i % 100 == 0) ? 777 : 500, false};               // 99% steady -> Zone 0 Zero-Skip
    }

    run_case(engine, "S1 Clean 100% (no-zskip)", s1, false);
    run_case(engine, "S2 PII 80% E-Core Veto",   s2, false);
    run_case(engine, "S3 Steady 99% Zero-Skip",  s3, true);
    return 0;
}
