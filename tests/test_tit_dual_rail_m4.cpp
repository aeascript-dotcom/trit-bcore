#include "tit_dual_rail_m4.hpp"

#include <chrono>
#include <iomanip>
#include <iostream>
#include <string>
#include <unordered_map>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const std::string& label) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::cerr << "[FAIL] " << label << "\n";
    }
}

}  // namespace

int main() {
    const std::string src = R"(
        shelf 0:21
        phase 0
        airlock_in t0, 1
        airlock_in t1, 2
        tadd t2, t0, t1
        store 1, 0, t2
        halt

        phase 1
        load t0, 1, 0
        ldi t1, 1
        ldi t2, 0
    loop:
        tadd t2, t2, t0
        tsub t0, t0, t1
        br3 t0, done, done, loop
    done:
        store 2, 0, t2
        halt

        phase 2
        load t0, 2, 0
        airlock_out t0
        halt
    )";
    auto wr = tit::compile_wave_source(src);
    tit::DualRailM4Engine engine(wr.bundle, 0, 21);

    // 1. Verify macOS QoS classes actually applied (E-Core BACKGROUND vs P-Core USER_INTERACTIVE)
    {
        auto st = engine.stats();
#if TIT_HAS_APPLE_QOS
        check(st.e_core_qos_verified, "e_core_qos_background_verified");
        check(st.p_core_qos_verified, "p_core_qos_user_interactive_verified");
#else
        check(!st.e_core_qos_verified && !st.p_core_qos_verified, "non_apple_qos_flags_false");
#endif
        check(engine.gate_state() == 0, "zone0_gate_starts_at_zero_sleep");
    }

    // 2. Clean +1 request -> E-Core allows -> Zone 0 opens -> P-Core executes JIT -> exact parity with TritVM
    {
        std::unordered_map<uint8_t, tit::AirlockInput> ports = {
            {1, tit::AirlockInput{60, false}},
            {2, tit::AirlockInput{40, false}},
        };
        tit::TritVM ref_vm;
        ref_vm.set_port(1, 60, false);
        ref_vm.set_port(2, 40, false);
        auto ref = tit::run_wave_shelf_2t(ref_vm, wr.bundle, 0, 21, tit::MASK_ALL_3P);
        auto got = engine.execute(ports, true);

        check(got.halted_cleanly && ref.halted_cleanly, "clean_run_halted");
        check(got.public_outputs == ref.public_outputs && got.public_outputs.size() == 1 && got.public_outputs[0] == 5050,
              "clean_run_output_5050_parity");
        check(got.steps == ref.steps, "clean_run_exact_steps_parity");
        check(engine.gate_state() == 0, "zone0_gate_returns_to_zero_after_run");

        auto st = engine.stats();
        check(st.e_core_guard_runs == 1 && st.p_core_action_runs == 1, "clean_run_1e_1p");
    }

    // 3. Zone 0 ZERO_SKIP: identical input -> 0 E-Core wake, 0 P-Core wake!
    {
        std::unordered_map<uint8_t, tit::AirlockInput> ports = {
            {1, tit::AirlockInput{60, false}},
            {2, tit::AirlockInput{40, false}},
        };
        auto got = engine.execute(ports, true);
        auto st = engine.stats();
        check(got.halted_cleanly && got.public_outputs.size() == 1 && got.public_outputs[0] == 5050,
              "zero_skip_cached_result_exact");
        check(st.zone0_zero_skips == 1 && st.p_core_action_runs == 1 && st.e_core_guard_runs == 1,
              "zero_skip_keeps_p_core_and_e_core_asleep");
    }

    // 4. Tainted PII (-1 VETO): E-Core traps -> Zone 0 CUTS POWER -> P-Core NEVER WAKES!
    {
        std::unordered_map<uint8_t, tit::AirlockInput> ports = {
            {1, tit::AirlockInput{60, true}},  // PII tainted!
            {2, tit::AirlockInput{40, false}},
        };
        auto st_before = engine.stats();
        auto got = engine.execute(ports, true);
        auto st_after = engine.stats();

        check(!got.halted_cleanly && got.trap == tit::Trap::AIRLOCK_VIOLATION && got.status_trit == -1,
              "veto_trap_airlock_violation");
        check(got.public_outputs.empty(), "veto_zero_public_leak");
        check(engine.gate_state() == -1, "zone0_gate_latched_veto_minus1");
        check(st_after.e_core_guard_runs == st_before.e_core_guard_runs + 1, "veto_ran_on_e_core");
        check(st_after.p_core_action_runs == st_before.p_core_action_runs, "veto_cut_p_core_never_woke");
        check(st_after.zone0_veto_cuts == 1, "veto_cut_recorded");
    }

    // 5. 4-Lane Lock-Free Dual-Rail M4 (4 E-Cores + Zone0 Ring + 4 P-Cores JIT) full parity + VETO cut + ZERO_SKIP
    {
        tit::DualRail4LaneM4 engine4(wr.bundle, 0, 21);
        auto st0 = engine4.stats();
#if TIT_HAS_APPLE_QOS
        check(st0.e_cores_qos_ok == engine4.lane_count(), "4lane_all_e_cores_qos_ok");
        check(st0.p_cores_qos_ok == engine4.lane_count(), "4lane_all_p_cores_qos_ok");
#else
        check(st0.e_cores_qos_ok == 0 && st0.p_cores_qos_ok == 0, "4lane_non_apple_qos_zero");
#endif

        // Mixed batch of 400 requests: 200 clean unique, 100 tainted PII (-1 VETO), 100 clean repeats
        std::vector<tit::DualRailBatchReq> batch;
        batch.reserve(400);
        for (int i = 0; i < 400; ++i) {
            tit::DualRailBatchReq req;
            if (i >= 200 && i < 300) {
                req.ports = {{1, {50 + (i % 20), true}}, {2, {10, false}}};  // PII attack
            } else if (i >= 300) {
                req.ports = {{1, {100, false}}, {2, {0, false}}};  // identical clean repeats
            } else {
                req.ports = {{1, {50 + (i % 40), false}}, {2, {10, false}}};
            }
            batch.push_back(std::move(req));
        }

        auto res4 = engine4.execute_batch(batch, true);
        check(res4.size() == batch.size(), "4lane_batch_size_400");

        tit::TritVM ref_vm;
        bool all_match = true;
        for (size_t i = 0; i < batch.size(); ++i) {
            ref_vm.reset_for_request();
            ref_vm.airlock_ports = batch[i].ports;
            auto ref = tit::run_wave_shelf_2t(ref_vm, wr.bundle, 0, 21, tit::MASK_ALL_3P);
            if (res4[i].halted_cleanly != ref.halted_cleanly ||
                res4[i].trap != ref.trap ||
                res4[i].status_trit != ref.status_trit ||
                res4[i].steps != ref.steps ||
                res4[i].public_outputs != ref.public_outputs) {
                all_match = false;
                break;
            }
        }
        check(all_match, "4lane_batch_400_exact_parity_with_tritvm");

        auto st1 = engine4.stats();
        check(st1.zone0_veto_cuts == 100, "4lane_veto_cut_all_100_pii");
        check(st1.zone0_zero_skips >= 90, "4lane_zero_skip_triggered");
        check(st1.p_core_action_runs == 400 - st1.zone0_veto_cuts - st1.zone0_zero_skips,
              "4lane_p_core_only_ran_clean_unique");

        // 5b. Ring wraparound test: 1,200 unique requests (300/lane > RING_CAP=256)
        std::vector<tit::DualRailBatchReq> wrap_batch;
        wrap_batch.reserve(1200);
        for (int i = 0; i < 1200; ++i) {
            wrap_batch.push_back({{{1, {10 + (i % 50), false}}, {2, {5, false}}}, 1000000});
        }
        auto wrap_res = engine4.execute_batch(wrap_batch, false);
        bool wrap_ok = (wrap_res.size() == 1200);
        for (size_t i = 0; wrap_ok && i < wrap_res.size(); ++i) {
            int n = 15 + static_cast<int>(i % 50);
            int expected = n * (n + 1) / 2;
            if (!wrap_res[i].halted_cleanly || wrap_res[i].public_outputs.size() != 1 ||
                wrap_res[i].public_outputs[0] != expected) {
                wrap_ok = false;
            }
        }
        check(wrap_ok, "4lane_ring_wraparound_1200_gt_256_per_lane");

        // 5c. ZERO_SKIP must NOT fail-open when max_steps shrinks!
        {
            std::unordered_map<uint8_t, tit::AirlockInput> ports = {
                {1, tit::AirlockInput{60, false}},
                {2, tit::AirlockInput{40, false}},
            };
            auto r_ok = engine.execute(ports, true, 1000000);
            auto r_tight = engine.execute(ports, true, 20);  // too small for 100-iter loop!
            check(r_ok.halted_cleanly && !r_tight.halted_cleanly && r_tight.trap == tit::Trap::STEP_LIMIT_EXCEEDED,
                  "zero_skip_respects_max_steps_budget");
        }

        // 5d. Concurrent callers on execute() must not corrupt shared state
        {
            std::atomic<int> ok_cnt{0};
            auto worker = [&](int base_val) {
                for (int k = 0; k < 25; ++k) {
                    int v = base_val + k;
                    std::unordered_map<uint8_t, tit::AirlockInput> p = {
                        {1, tit::AirlockInput{v, false}},
                        {2, tit::AirlockInput{0, false}},
                    };
                    auto r = engine.execute(p, false);
                    if (r.halted_cleanly && r.public_outputs.size() == 1 &&
                        r.public_outputs[0] == v * (v + 1) / 2) {
                        ok_cnt.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            };
            std::thread t1(worker, 20);
            std::thread t2(worker, 60);
            t1.join();
            t2.join();
            check(ok_cnt.load() == 50, "concurrent_execute_callers_serialized_50of50");
        }
    }

    // 6. Benchmark live Single-Lane Dual-Rail M4 (N=500 requests, alternating inputs)
    {
        constexpr int N = 500;
        auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < N; ++i) {
            std::unordered_map<uint8_t, tit::AirlockInput> p = {
                {1, tit::AirlockInput{100 + (i % 10), false}},
                {2, tit::AirlockInput{50, false}},
            };
            engine.execute(p, false);
        }
        auto t1 = std::chrono::steady_clock::now();
        double avg_us = std::chrono::duration<double, std::micro>(t1 - t0).count() / N;
        std::cout << std::fixed << std::setprecision(2)
                  << "[BENCH M4 DUAL-RAIL] E-Core(-1) -> Zone0 -> P-Core(+1 JIT) (N=" << N << "): "
                  << avg_us << " us/req\n";
    }

    std::cout << "test_tit_dual_rail_m4: pass=" << g_pass << " fail=" << g_fail << "\n";
    return (g_fail == 0) ? 0 : 1;
}
