// Unit tests for trit::GenericDualRail (include/trit_bcore_generic.hpp)
// Copyright (c) 2026 ALAB / Eddy. Dual-Licensed: AGPL-3.0 OR Commercial.

#include "trit_bcore_generic.hpp"

#include <cstdint>
#include <cstdio>
#include <vector>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                 \
    do {                                                                 \
        if (cond) {                                                      \
            ++g_pass;                                                    \
        } else {                                                         \
            ++g_fail;                                                    \
            std::fprintf(stderr, "FAIL [%d]: %s\n", __LINE__, (msg));    \
        }                                                                \
    } while (0)

struct Item {
    int32_t x;
    bool    bad;
    bool operator==(const Item& o) const { return x == o.x && bad == o.bad; }
};

int main() {
    auto guard = [](const Item& it) -> trit::GuardVerdict {
        return (it.bad || it.x < 0) ? trit::GuardVerdict::Veto : trit::GuardVerdict::Pass;
    };
    auto action = [](const Item& it) -> int64_t {
        return static_cast<int64_t>(it.x) * static_cast<int64_t>(it.x) + 7;
    };

    // Test 1: Auto-lane detection & QoS/affinity
    {
        trit::GenericDualRail<Item, int64_t> eng(guard, action);
        auto st = eng.stats();
        CHECK(st.lanes >= 1 && st.lanes <= 4, "auto lane count in [1..4]");
#if TRIT_GENERIC_HAS_APPLE_QOS
        CHECK(st.e_qos_ok == st.lanes, "all E-core guard lanes set QOS_CLASS_UTILITY");
        CHECK(st.p_qos_ok == st.lanes, "all P-core action lanes set QOS_CLASS_USER_INTERACTIVE");
#endif

        // Empty batch
        auto empty_out = eng.execute_batch({}, false);
        CHECK(empty_out.empty(), "empty batch returns empty vector");

        // Single clean & single veto
        auto one_clean = eng.execute_batch({Item{9, false}}, false);
        CHECK(one_clean.size() == 1 && one_clean[0].verdict == trit::GuardVerdict::Pass && one_clean[0].value == 88,
              "single clean item parity");

        auto one_veto = eng.execute_batch({Item{9, true}}, false);
        CHECK(one_veto.size() == 1 && one_veto[0].verdict == trit::GuardVerdict::Veto && one_veto[0].value == 0,
              "single veto item cut at guard");

        // 80% Veto Cut batch (2,000 items)
        auto pre = eng.stats();
        std::vector<Item> pii(2000);
        for (size_t i = 0; i < pii.size(); ++i) {
            pii[i] = Item{static_cast<int32_t>(i + 1), (i % 5 != 0)};
        }
        auto pii_out = eng.execute_batch(pii, false);
        auto post = eng.stats();

        size_t mismatches = 0;
        for (size_t i = 0; i < pii.size(); ++i) {
            if (pii[i].bad) {
                if (pii_out[i].verdict != trit::GuardVerdict::Veto || pii_out[i].value != 0) ++mismatches;
            } else {
                if (pii_out[i].verdict != trit::GuardVerdict::Pass || pii_out[i].value != action(pii[i])) ++mismatches;
            }
        }
        CHECK(mismatches == 0, "2000-item 80% veto batch bit-exact parity");
        CHECK((post.guard_runs - pre.guard_runs) == 2000, "all 2000 items inspected by E-core guard");
        CHECK((post.veto_cuts - pre.veto_cuts) == 1600, "exact 1600 items veto-cut at E-core");
        CHECK((post.action_runs - pre.action_runs) == 400, "exact 400 clean items reached P-core");

        // Steady 99% Zero-Skip batch (2,000 items)
        auto pre_z = eng.stats();
        std::vector<Item> steady(2000, Item{42, false});
        for (size_t i = 0; i < steady.size(); i += 100) steady[i].x = 13;
        auto z_out = eng.execute_batch(steady, true);
        auto post_z = eng.stats();

        size_t z_mis = 0;
        for (size_t i = 0; i < steady.size(); ++i) {
            if (z_out[i].verdict == trit::GuardVerdict::Veto || z_out[i].value != action(steady[i])) ++z_mis;
        }
        CHECK(z_mis == 0, "2000-item steady zero-skip parity");
        CHECK((post_z.zero_skips - pre_z.zero_skips) >= 1900, "zone 0 skipped >= 1900 steady items");
        CHECK((post_z.action_runs - pre_z.action_runs) <= 100, "P-core action ran <= 100 times on steady stream");
    }

    // Test 2: Explicit 1-lane mode (works on 2-core VMs/CI)
    {
        trit::GenericDualRail<Item, int64_t> eng1(guard, action, 1);
        CHECK(eng1.stats().lanes == 1, "explicit 1-lane constructor");
        std::vector<Item> batch(250);
        for (size_t i = 0; i < batch.size(); ++i) batch[i] = Item{static_cast<int32_t>(i), (i % 2 == 0)};
        auto out = eng1.execute_batch(batch, false);
        size_t ok = 0;
        for (size_t i = 0; i < batch.size(); ++i) {
            if (batch[i].bad) {
                if (out[i].verdict == trit::GuardVerdict::Veto) ++ok;
            } else {
                if (out[i].verdict == trit::GuardVerdict::Pass && out[i].value == action(batch[i])) ++ok;
            }
        }
        CHECK(ok == batch.size(), "1-lane batch parity 250/250");
    }

    std::printf("test_trit_bcore_generic: pass=%d fail=%d\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
