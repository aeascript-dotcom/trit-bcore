// TiT B-core ("Break Core") — Standalone Reproducible Benchmark
// Copyright (c) 2026 ALAB / Eddy. Dual-Licensed: AGPL-3.0 OR Commercial.
//
// Measures end-to-end 3-Phase execution via the public C-ABI (libtit_bcore):
//   S1: Heavy Compute (100% clean, Zero-Skip OFF)
//   S2: PII Attack 80% (tainted inputs veto-cut at 0° Guard before reaching P-Cores)
//   S3: Steady Stream 99% (identical inputs bypassed at Zone 0 Zero-Skip)
//   S4: Stress Burst (10,000 items)
// Verifies 100% bit-exact parity against deterministic reference formula.

#include "tit_bcore_c_api.h"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

#if defined(__APPLE__)
#include <sys/resource.h>
#elif defined(__linux__)
#include <fstream>
#include <string>
#endif

static double peak_rss_mb() {
#if defined(__APPLE__)
    struct rusage ru {};
    if (getrusage(RUSAGE_SELF, &ru) == 0) {
        return static_cast<double>(ru.ru_maxrss) / (1024.0 * 1024.0);
    }
    return 0.0;
#elif defined(__linux__)
    std::ifstream f("/proc/self/status");
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("VmHWM:", 0) == 0) {
            unsigned long kb = 0;
            if (std::sscanf(line.c_str(), "VmHWM: %lu kB", &kb) == 1) {
                return static_cast<double>(kb) / 1024.0;
            }
        }
    }
    return 0.0;
#else
    return 0.0;
#endif
}

struct RefOut {
    int32_t val;
    int8_t  status;
    uint8_t halted;
};

static RefOut reference_s77(int32_t a, int32_t b, uint8_t tainted) {
    if (tainted || a < -7174453 || a > 7174453 || b < -7174453 || b > 7174453) {
        return {0, -1, 0};
    }
    int64_t n = static_cast<int64_t>(a) + static_cast<int64_t>(b);
    if (n <= 0) return {0, 1, 1};
    int64_t sum = (n * (n + 1)) / 2;
    if (sum > 7174453) sum = 7174453;
    return {static_cast<int32_t>(sum), 1, 1};
}

static int run_scenario(
    TitBCoreHandle* h,
    const char* name,
    uint32_t count,
    int mode,
    uint8_t enable_zskip)
{
    std::vector<int32_t> vals(count * 2, 0);
    std::vector<uint8_t> taints(count * 2, 0);

    for (uint32_t i = 0; i < count; ++i) {
        if (mode == 1) { // Heavy Compute
            vals[i * 2]     = static_cast<int32_t>(200 + (i % 800));
            vals[i * 2 + 1] = 100;
            taints[i * 2]   = 0;
        } else if (mode == 2) { // PII 80% Attack
            vals[i * 2]     = static_cast<int32_t>(400 + (i % 100));
            vals[i * 2 + 1] = 100;
            taints[i * 2]   = (i % 5 != 0) ? 1 : 0;
        } else { // Steady 99% Zero-Skip
            vals[i * 2]     = (i % 100 != 0) ? 500 : 450;
            vals[i * 2 + 1] = 100;
            taints[i * 2]   = 0;
        }
    }

    std::vector<int32_t> out_vals(count, 0);
    std::vector<int8_t>  out_stat(count, 0);
    std::vector<uint8_t> out_halt(count, 0);
    std::vector<uint32_t> out_cnt(count, 0);

    TitBCoreStatsC pre {};
    tit_bcore_get_stats(h, &pre);

    auto t0 = std::chrono::steady_clock::now();
    int32_t rc = tit_bcore_exec_batch_3p_v2(
        h, vals.data(), taints.data(),
        count, 2, 1, enable_zskip, 100000,
        out_vals.data(), out_stat.data(), out_halt.data(), out_cnt.data());
    auto t1 = std::chrono::steady_clock::now();

    if (rc != TIT_BCORE_OK) {
        std::fprintf(stderr, "FAIL %s: rc=%d\n", name, rc);
        return 1;
    }

    TitBCoreStatsC post {};
    tit_bcore_get_stats(h, &post);

    uint32_t mismatches = 0;
    for (uint32_t i = 0; i < count; ++i) {
        RefOut exp = reference_s77(vals[i * 2], vals[i * 2 + 1], taints[i * 2]);
        if (out_vals[i] != exp.val || out_stat[i] != exp.status || out_halt[i] != exp.halted) {
            ++mismatches;
        }
    }

    double ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    double us_per_item = (ms * 1000.0) / static_cast<double>(count);
    uint64_t dv = post.zone0_veto_cuts - pre.zone0_veto_cuts;
    uint64_t dz = post.zone0_zero_skips - pre.zone0_zero_skips;

    std::printf("  %-24s | %6u items | %7.2f ms | %6.2f us/item | veto=%5llu | zskip=%5llu | parity=%u/%u\n",
                name, count, ms, us_per_item,
                static_cast<unsigned long long>(dv),
                static_cast<unsigned long long>(dz),
                count - mismatches, count);
    return mismatches == 0 ? 0 : 1;
}

int main(int argc, char** argv) {
    const char* titf_path = (argc > 1) ? argv[1] : "examples/sample_s77.TiTF";
    TitBCoreHandle* h = tit_bcore_create_from_titf_file(titf_path, 0, 77);
    if (!h) {
        std::fprintf(stderr, "ERROR: Failed to load '%s' (tower=0, shelf=77)\n", titf_path);
        return 1;
    }

    std::printf("=== TiT B-core Standalone C-ABI Benchmark (%s) ===\n", titf_path);
    int fail = 0;
    fail |= run_scenario(h, "S1 Heavy (no-zskip)", 1000,  1, 0);
    fail |= run_scenario(h, "S2 PII 80% Veto Cut", 2000,  2, 0);
    fail |= run_scenario(h, "S3 Steady 99% ZSkip", 2000,  3, 1);
    fail |= run_scenario(h, "S4 Stress Burst 10k", 10000, 1, 0);

    TitBCoreStatsC st {};
    tit_bcore_get_stats(h, &st);
    std::printf("  Summary: E-Guard=%llu | P-Action=%llu | Veto=%llu | ZSkip=%llu | QoS=(%uE/%uP) | PeakRSS=%.2f MB\n",
                static_cast<unsigned long long>(st.e_core_guard_runs),
                static_cast<unsigned long long>(st.p_core_action_runs),
                static_cast<unsigned long long>(st.zone0_veto_cuts),
                static_cast<unsigned long long>(st.zone0_zero_skips),
                st.e_cores_qos_ok, st.p_cores_qos_ok,
                peak_rss_mb());

    tit_bcore_destroy(h);
    return fail;
}
