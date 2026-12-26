#pragma once

#include "tit_jit_arm64.hpp"
#include "tit_wave.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <unordered_map>
#include <vector>

#if defined(__APPLE__)
#include <pthread/qos.h>
#define TIT_HAS_APPLE_QOS 1
#else
#define TIT_HAS_APPLE_QOS 0
#if defined(__linux__)
#include <cstdio>
#include <pthread.h>
#include <sched.h>
#endif
#endif

namespace tit {

// Dual-Rail Push-Pull Ternary Engine for Apple Silicon M4:
//   - Rail -1 (E-Core, QOS_CLASS_BACKGROUND):       Runs 0° Guard rail (Airlock/PII/Safety)
//   - Center 0 (ZeroGate atomic switch):            Power-gates P-Core (sleeps on 0 or -1 VETO)
//   - Rail +1 (P-Core, QOS_CLASS_USER_INTERACTIVE): Runs 120° Core + 240° Public via ARM64 JIT
//
// Invariants:
//   1. If 0° Guard produces VETO (-1) or Trap, Zone 0 Gate cuts power: P-Core NEVER wakes (p_core_runs += 0).
//   2. If input delta == 0 (unchanged since last clean run when zero_skip=true), Zone 0 stays 0: P-Core sleeps.
//   3. All 3-Phase memory/register isolation rules match single-threaded TritVM 100%.

struct DualRailStats {
    uint64_t e_core_guard_runs = 0;
    uint64_t p_core_action_runs = 0;
    uint64_t zone0_veto_cuts = 0;
    uint64_t zone0_zero_skips = 0;
    bool e_core_qos_verified = false;
    bool p_core_qos_verified = false;
};

class DualRailM4Engine {
public:
    explicit DualRailM4Engine(const WaveBundle& bundle, uint8_t tower_id, uint8_t shelf_f)
        : bundle_(bundle), tower_id_(tower_id), shelf_f_(shelf_f) {
        sh_ = bundle_.find_shelf(tower_id_, shelf_f_);
        if (!sh_) {
            throw std::invalid_argument("DualRailM4Engine: shelf not found in bundle");
        }
#if TIT_HAS_ARM64_JIT
        compiled_ = TitJitArm64::compile_shelf(*sh_, bundle_.phase_mask);
#endif
        e_thread_ = std::thread([this]() { e_core_guard_loop(); });
        p_thread_ = std::thread([this]() { p_core_action_loop(); });

        // Wait until both worker threads have applied their macOS QoS classes
        std::unique_lock<std::mutex> lk(mu_);
        cv_done_.wait(lk, [this]() { return e_ready_ && p_ready_; });
    }

    ~DualRailM4Engine() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
            e_req_pending_ = true;
            p_req_pending_ = true;
        }
        cv_e_.notify_one();
        cv_p_.notify_one();
        if (e_thread_.joinable()) e_thread_.join();
        if (p_thread_.joinable()) p_thread_.join();
    }

    DualRailM4Engine(const DualRailM4Engine&) = delete;
    DualRailM4Engine& operator=(const DualRailM4Engine&) = delete;

    // Submit one request through: E-Core (-1 Guard) -> Zone 0 Gate -> P-Core (+1 Action JIT).
    // Thread-safe: concurrent callers are strictly serialized via call_mu_.
    // If `enable_zero_skip` is true, matches BOTH ports AND max_steps against last clean run.
    RunResult execute(const std::unordered_map<uint8_t, AirlockInput>& ports,
                      bool enable_zero_skip = false,
                      uint64_t max_steps = 1000000) {
        std::lock_guard<std::mutex> call_lk(call_mu_);
        std::unique_lock<std::mutex> lk(mu_);

        // Zone 0 ZERO_SKIP fast check: must match BOTH ports AND max_steps!
        if (enable_zero_skip && has_last_clean_ &&
            last_max_steps_ == max_steps &&
            ports_equal(ports, last_ports_)) {
            gate_trit_.store(0, std::memory_order_release);
            ++stats_.zone0_zero_skips;
            return last_result_;
        }

        cur_ports_ = ports;
        cur_max_steps_ = max_steps;
        done_ = false;
        gate_trit_.store(0, std::memory_order_release);

        // Wake E-Core (-1 Guard) first
        e_req_pending_ = true;
        lk.unlock();
        cv_e_.notify_one();

        // Wait for pipeline completion (either VETO cut at Zone 0 or P-Core completion)
        lk.lock();
        cv_done_.wait(lk, [this]() { return done_; });

        RunResult out = cur_result_;
        if (out.halted_cleanly && out.status_trit >= 0) {
            has_last_clean_ = true;
            last_ports_ = ports;
            last_max_steps_ = max_steps;
            last_result_ = out;
        } else {
            has_last_clean_ = false;
        }
        return out;
    }

    DualRailStats stats() const {
        std::lock_guard<std::mutex> lk(mu_);
        return stats_;
    }

    int8_t gate_state() const {
        return gate_trit_.load(std::memory_order_acquire);
    }

private:
    static bool ports_equal(const std::unordered_map<uint8_t, AirlockInput>& a,
                            const std::unordered_map<uint8_t, AirlockInput>& b) {
        if (a.size() != b.size()) return false;
        for (const auto& kv : a) {
            auto it = b.find(kv.first);
            if (it == b.end()) return false;
            if (it->second.raw_value != kv.second.raw_value ||
                it->second.tainted_pii != kv.second.tainted_pii) {
                return false;
            }
        }
        return true;
    }

    // Rail -1: E-Core Guard Thread (0° Guard ONLY)
    void e_core_guard_loop() {
#if TIT_HAS_APPLE_QOS
        pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0);
        qos_class_t actual_qos = QOS_CLASS_UNSPECIFIED;
        int rel_prio = 0;
        bool qos_ok = (pthread_get_qos_class_np(pthread_self(), &actual_qos, &rel_prio) == 0 &&
                       actual_qos == QOS_CLASS_BACKGROUND);
#else
        bool qos_ok = false;  // Non-Apple platform: QoS core-class pinning unavailable
#endif
        {
            std::lock_guard<std::mutex> lk(mu_);
            stats_.e_core_qos_verified = qos_ok;
            e_ready_ = true;
        }
        cv_done_.notify_one();

        while (true) {
            std::unique_lock<std::mutex> lk(mu_);
            cv_e_.wait(lk, [this]() { return e_req_pending_; });
            if (stop_) break;
            e_req_pending_ = false;

            RunResult r0{};
            try {
                // Prepare VM for 0° Guard on E-Core
                vm_.reset_for_request();
                vm_.airlock_ports = cur_ports_;
                const uint64_t budget = cur_max_steps_;
                lk.unlock();

#if TIT_HAS_ARM64_JIT
                r0 = TitJitArm64::run_compiled_shelf(vm_, compiled_, MASK_P0_GUARD, budget, false);
#else
                r0 = run_wave_shelf_ptr(vm_, bundle_, sh_, MASK_P0_GUARD, budget, false, false);
#endif
            } catch (...) {
                if (lk.owns_lock()) lk.unlock();
                r0.halted_cleanly = false;
                r0.trap = Trap::INVALID_OPCODE;
                r0.status_trit = -1;
            }

            lk.lock();
            ++stats_.e_core_guard_runs;
            if (!r0.halted_cleanly || r0.status_trit < 0) {
                // Fail-Closed Zone 0 CUT (-1): NEVER wake P-Core!
                gate_trit_.store(-1, std::memory_order_release);
                ++stats_.zone0_veto_cuts;
                cur_result_ = r0;
                done_ = true;
                lk.unlock();
                cv_done_.notify_one();
            } else {
                // Open Zone 0 Switch (+1): hand off to P-Core (120° Core + 240° Public)
                guard_steps_ = r0.steps;
                guard_status_ = r0.status_trit;
                gate_trit_.store(1, std::memory_order_release);
                p_req_pending_ = true;
                lk.unlock();
                cv_p_.notify_one();
            }
        }
    }

    // Rail +1: P-Core Action Thread (120° Core + 240° Public via Native ARM64 JIT)
    void p_core_action_loop() {
#if TIT_HAS_APPLE_QOS
        pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
        qos_class_t actual_qos = QOS_CLASS_UNSPECIFIED;
        int rel_prio = 0;
        bool qos_ok = (pthread_get_qos_class_np(pthread_self(), &actual_qos, &rel_prio) == 0 &&
                       actual_qos == QOS_CLASS_USER_INTERACTIVE);
#else
        bool qos_ok = false;  // Non-Apple platform: QoS core-class pinning unavailable
#endif
        {
            std::lock_guard<std::mutex> lk(mu_);
            stats_.p_core_qos_verified = qos_ok;
            p_ready_ = true;
        }
        cv_done_.notify_one();

        while (true) {
            std::unique_lock<std::mutex> lk(mu_);
            cv_p_.wait(lk, [this]() { return p_req_pending_; });
            if (stop_) break;
            p_req_pending_ = false;

            const uint64_t rem = (cur_max_steps_ > guard_steps_) ? (cur_max_steps_ - guard_steps_) : 0;
            const int8_t prev_status = guard_status_;
            lk.unlock();

            // Preserve sticky HOLD status from 0° Guard if port_missing occurred
            const uint8_t action_mask = static_cast<uint8_t>(MASK_P1_CORE | MASK_P2_PUBLIC);
            RunResult r12{};
            try {
#if TIT_HAS_ARM64_JIT
                r12 = TitJitArm64::run_compiled_shelf(vm_, compiled_, action_mask, rem, false);
#else
                r12 = run_wave_shelf_ptr(vm_, bundle_, sh_, action_mask, rem, false, false);
#endif
            } catch (...) {
                r12.halted_cleanly = false;
                r12.trap = Trap::INVALID_OPCODE;
                r12.status_trit = -1;
            }
            r12.steps += guard_steps_;
            if (r12.halted_cleanly && prev_status == 0 && r12.status_trit > 0) {
                r12.status_trit = 0;  // preserve sticky HOLD from 0° Guard
            }

            // Close Zone 0 Gate back to 0 (sleep)
            gate_trit_.store(0, std::memory_order_release);

            lk.lock();
            ++stats_.p_core_action_runs;
            cur_result_ = std::move(r12);
            done_ = true;
            lk.unlock();
            cv_done_.notify_one();
        }
    }

    WaveBundle bundle_;
    uint8_t tower_id_ = 0;
    uint8_t shelf_f_ = 0;
    const ShelfWave* sh_ = nullptr;
#if TIT_HAS_ARM64_JIT
    TitJitArm64::CompiledShelf compiled_;
#endif

    TritVM vm_;
    std::atomic<int8_t> gate_trit_{0};  // -1 VETO CUT, 0 SLEEP/OFF, +1 ALLOW/OPEN

    std::mutex call_mu_;
    mutable std::mutex mu_;
    std::condition_variable cv_e_;
    std::condition_variable cv_p_;
    std::condition_variable cv_done_;
    bool e_ready_ = false;
    bool p_ready_ = false;
    bool stop_ = false;
    bool e_req_pending_ = false;
    bool p_req_pending_ = false;
    bool done_ = false;

    std::unordered_map<uint8_t, AirlockInput> cur_ports_;
    uint64_t cur_max_steps_ = 1000000;
    uint64_t guard_steps_ = 0;
    int8_t guard_status_ = 1;
    RunResult cur_result_{};

    bool has_last_clean_ = false;
    std::unordered_map<uint8_t, AirlockInput> last_ports_;
    uint64_t last_max_steps_ = 0;
    RunResult last_result_{};
    DualRailStats stats_{};

    std::thread e_thread_;
    std::thread p_thread_;
};

// ============================================================================
// TiT B-core (Break Core) — 4-Lane Lock-Free Dual-Rail M4 Engine
// (4 E-Cores [-1 Guard] | Lock-Free Zone 0 Ring | 4 P-Cores [+1 ARM64 JIT])
// Uses all 8 cores of Apple M4 with zero mutex in the hot pipeline!
// ============================================================================

struct DualRailBatchReq {
    std::unordered_map<uint8_t, AirlockInput> ports;
    uint64_t max_steps = 1000000;
};

struct DualRail4LaneStats {
    uint64_t e_core_guard_runs = 0;
    uint64_t p_core_action_runs = 0;
    uint64_t zone0_veto_cuts = 0;
    uint64_t zone0_zero_skips = 0;
    uint32_t e_cores_qos_ok = 0;
    uint32_t p_cores_qos_ok = 0;
};

class DualRail4LaneM4 {
public:
    static constexpr size_t NUM_LANES = 4;
    static constexpr size_t MAX_LANES = 4;
    static constexpr size_t RING_CAP = 64;   // power of 2 (~135 KB/lane, fits L2 cache & <15 MB Linux RSS)
    static constexpr size_t RING_MASK = RING_CAP - 1;

    static size_t auto_detect_lanes() {
        unsigned hw = std::thread::hardware_concurrency();
        if (hw == 0) return 2;
        size_t half = static_cast<size_t>(hw / 2U);
        return std::max<size_t>(1, std::min<size_t>(MAX_LANES, half));
    }

    explicit DualRail4LaneM4(const WaveBundle& bundle, uint8_t tower_id, uint8_t shelf_f,
                             size_t requested_lanes = 0)
        : bundle_(bundle),
          tower_id_(tower_id),
          shelf_f_(shelf_f),
          lane_count_(requested_lanes == 0
                          ? auto_detect_lanes()
                          : std::max<size_t>(1, std::min<size_t>(MAX_LANES, requested_lanes))) {
        sh_ = bundle_.find_shelf(tower_id_, shelf_f_);
        if (!sh_) {
            throw std::invalid_argument("DualRail4LaneM4: shelf not found in bundle");
        }
#if TIT_HAS_ARM64_JIT
        compiled_ = TitJitArm64::compile_shelf(*sh_, bundle_.phase_mask);
#endif
        for (size_t i = 0; i < lane_count_; ++i) {
            lanes_[i] = std::make_unique<Lane>(this, i);
        }
    }

    size_t lane_count() const { return lane_count_; }

    ~DualRail4LaneM4() {
        for (auto& lane : lanes_) {
            if (lane) lane->shutdown();
        }
    }

    DualRail4LaneM4(const DualRail4LaneM4&) = delete;
    DualRail4LaneM4& operator=(const DualRail4LaneM4&) = delete;

    // Execute a batch across all 4 E-Core (-1) + 4 P-Core (+1 JIT) lanes in parallel.
    // Thread-safe: concurrent batch callers are serialized via batch_mu_.
    // Preserves exact input order in the returned vector.
    std::vector<RunResult> execute_batch(const std::vector<DualRailBatchReq>& reqs,
                                         bool enable_zero_skip = false) {
        std::lock_guard<std::mutex> batch_lk(batch_mu_);
        const size_t n = reqs.size();
        std::vector<RunResult> results(n);
        if (n == 0) return results;

        // Partition into lane_count_ contiguous slices (preserves per-lane ZERO_SKIP locality)
        const size_t chunk = (n + lane_count_ - 1) / lane_count_;
        size_t active_lanes = 0;
        for (size_t l = 0; l < lane_count_; ++l) {
            size_t begin = l * chunk;
            if (begin >= n) break;
            size_t end = std::min(n, begin + chunk);
            lanes_[l]->dispatch_slice(&reqs, &results, begin, end, enable_zero_skip);
            ++active_lanes;
        }
        for (size_t l = 0; l < active_lanes; ++l) {
            lanes_[l]->wait_slice();
        }
        return results;
    }

    // Execute a 240°-only B7 batch (m2[0..k-1] inputs) across all 4 E-Cores (bounds/ZERO_SKIP)
    // and 4 P-Cores (Native ARM64 JIT MASK_P2_PUBLIC). Thread-safe via batch_mu_.
    std::vector<RunResult> execute_batch_240(const std::vector<std::vector<int32_t>>& m2_inputs,
                                             bool enable_zero_skip = false,
                                             uint64_t max_steps = 1000000) {
        std::lock_guard<std::mutex> batch_lk(batch_mu_);
        const size_t n = m2_inputs.size();
        std::vector<RunResult> results(n);
        if (n == 0) return results;

        const size_t chunk = (n + lane_count_ - 1) / lane_count_;
        size_t active_lanes = 0;
        for (size_t l = 0; l < lane_count_; ++l) {
            size_t begin = l * chunk;
            if (begin >= n) break;
            size_t end = std::min(n, begin + chunk);
            lanes_[l]->dispatch_slice_240(&m2_inputs, &results, begin, end, enable_zero_skip, max_steps);
            ++active_lanes;
        }
        for (size_t l = 0; l < active_lanes; ++l) {
            lanes_[l]->wait_slice();
        }
        return results;
    }

    DualRail4LaneStats stats() const {
        DualRail4LaneStats s{};
        for (size_t l = 0; l < lane_count_; ++l) {
            s.e_core_guard_runs += lanes_[l]->e_runs.load(std::memory_order_relaxed);
            s.p_core_action_runs += lanes_[l]->p_runs.load(std::memory_order_relaxed);
            s.zone0_veto_cuts += lanes_[l]->veto_cuts.load(std::memory_order_relaxed);
            s.zone0_zero_skips += lanes_[l]->zero_skips.load(std::memory_order_relaxed);
            if (lanes_[l]->e_qos_ok.load(std::memory_order_relaxed)) ++s.e_cores_qos_ok;
            if (lanes_[l]->p_qos_ok.load(std::memory_order_relaxed)) ++s.p_cores_qos_ok;
        }
        return s;
    }

private:
    struct alignas(64) Zone0Slot {
        size_t out_idx = 0;
        uint64_t guard_steps = 0;
        uint64_t max_steps = 1000000;
        int8_t guard_status = 1;
        std::array<int32_t, BANK_SIZE> m1_bank{};
        std::array<int32_t, BANK_SIZE> m2_bank{};
    };

    struct alignas(64) Lane {
        DualRail4LaneM4* parent = nullptr;
        size_t lane_id = 0;

        // Lock-free SPSC Ring Buffer (E-Core producer -> P-Core consumer)
        std::array<Zone0Slot, RING_CAP> ring{};
        alignas(64) std::atomic<uint32_t> head{0};
        alignas(64) std::atomic<uint32_t> tail{0};
        alignas(64) std::atomic<bool> stop{false};

        // Slice control (E-Core wakes on cv_e_start; P-Core wakes ONLY when E-Core pushes to Zone0Ring!)
        std::mutex mu;
        std::condition_variable cv_e_start;
        std::condition_variable cv_p_wake;
        std::condition_variable cv_done;
        const std::vector<DualRailBatchReq>* cur_reqs = nullptr;
        const std::vector<std::vector<int32_t>>* cur_m2_reqs = nullptr;
        std::vector<RunResult>* cur_results = nullptr;
        size_t slice_begin = 0;
        size_t slice_end = 0;
        bool slice_zero_skip = false;
        bool slice_is_240 = false;
        uint64_t slice_max_steps = 1000000;
        bool e_start = false;
        std::atomic<bool> p_sleeping{false};
        std::atomic<size_t> remaining{0};

        // Stats (atomic, lock-free)
        std::atomic<uint64_t> e_runs{0};
        std::atomic<uint64_t> p_runs{0};
        std::atomic<uint64_t> p_completed{0};
        std::atomic<uint64_t> veto_cuts{0};
        std::atomic<uint64_t> zero_skips{0};
        std::atomic<bool> e_qos_ok{false};
        std::atomic<bool> p_qos_ok{false};
        std::atomic<bool> e_ready{false};
        std::atomic<bool> p_ready{false};

        // Per-lane VMs (strictly owned: guard_vm by E-Core, action_vm by P-Core)
        TritVM guard_vm;
        TritVM action_vm;

        std::thread e_thr;
        std::thread p_thr;

        Lane(DualRail4LaneM4* p, size_t id) : parent(p), lane_id(id) {
            try {
                e_thr = std::thread([this]() { e_loop(); });
                p_thr = std::thread([this]() { p_loop(); });
                while (!e_ready.load(std::memory_order_acquire) ||
                       !p_ready.load(std::memory_order_acquire)) {
                    std::this_thread::yield();
                }
            } catch (...) {
                shutdown();
                throw;
            }
        }

        ~Lane() { shutdown(); }

        void shutdown() {
            stop.store(true, std::memory_order_release);
            {
                std::lock_guard<std::mutex> lk(mu);
                e_start = true;
            }
            cv_e_start.notify_all();
            cv_p_wake.notify_all();
            if (e_thr.joinable()) e_thr.join();
            if (p_thr.joinable()) p_thr.join();
        }

        void dispatch_slice(const std::vector<DualRailBatchReq>* reqs,
                            std::vector<RunResult>* results,
                            size_t begin, size_t end, bool zskip) {
            std::lock_guard<std::mutex> lk(mu);
            cur_reqs = reqs;
            cur_m2_reqs = nullptr;
            cur_results = results;
            slice_begin = begin;
            slice_end = end;
            slice_zero_skip = zskip;
            slice_is_240 = false;
            remaining.store(end - begin, std::memory_order_release);
            e_start = true;
            // Wake ONLY E-Core (-1 Guard); P-Core stays asleep unless E-Core approves (+1) into Zone0Ring!
            cv_e_start.notify_one();
        }

        void dispatch_slice_240(const std::vector<std::vector<int32_t>>* m2_reqs,
                                std::vector<RunResult>* results,
                                size_t begin, size_t end, bool zskip, uint64_t max_steps) {
            std::lock_guard<std::mutex> lk(mu);
            cur_reqs = nullptr;
            cur_m2_reqs = m2_reqs;
            cur_results = results;
            slice_begin = begin;
            slice_end = end;
            slice_zero_skip = zskip;
            slice_is_240 = true;
            slice_max_steps = max_steps;
            remaining.store(end - begin, std::memory_order_release);
            e_start = true;
            cv_e_start.notify_one();
        }

        void wait_slice() {
            std::unique_lock<std::mutex> lk(mu);
            cv_done.wait(lk, [this]() { return remaining.load(std::memory_order_acquire) == 0; });
        }

        static bool ports_equal(const std::unordered_map<uint8_t, AirlockInput>& a,
                                const std::unordered_map<uint8_t, AirlockInput>& b) {
            if (a.size() != b.size()) return false;
            for (const auto& kv : a) {
                auto it = b.find(kv.first);
                if (it == b.end()) return false;
                if (it->second.raw_value != kv.second.raw_value ||
                    it->second.tainted_pii != kv.second.tainted_pii) {
                    return false;
                }
            }
            return true;
        }

        void complete_one() {
            if (remaining.fetch_sub(1, std::memory_order_acq_rel) == 1) {
                std::lock_guard<std::mutex> lk(mu);
                cv_done.notify_one();
            }
        }

        void e_loop() {
#if TIT_HAS_APPLE_QOS
            pthread_set_qos_class_self_np(QOS_CLASS_BACKGROUND, 0);
            qos_class_t q = QOS_CLASS_UNSPECIFIED;
            int rp = 0;
            e_qos_ok.store(pthread_get_qos_class_np(pthread_self(), &q, &rp) == 0 &&
                               q == QOS_CLASS_BACKGROUND,
                           std::memory_order_relaxed);
#elif defined(__linux__)
            char tname[16];
            std::snprintf(tname, sizeof(tname), "tit-bcore-e%zu", lane_id);
            (void)pthread_setname_np(pthread_self(), tname);
            // Best-effort 1:1 hardware core pinning on Linux (Guard lanes on CPUs 0..lane_count-1)
            unsigned hw = std::thread::hardware_concurrency();
            if (hw >= parent->lane_count_ * 2U && lane_id < CPU_SETSIZE) {
                cpu_set_t cs;
                CPU_ZERO(&cs);
                CPU_SET(static_cast<int>(lane_id), &cs);
                (void)pthread_setaffinity_np(pthread_self(), sizeof(cs), &cs);
            }
            // Linux thread naming/pinning is distinct from Apple QoS verification
            e_qos_ok.store(false, std::memory_order_relaxed);
#else
            e_qos_ok.store(false, std::memory_order_relaxed);
#endif
            e_ready.store(true, std::memory_order_release);

            while (true) {
                const std::vector<DualRailBatchReq>* reqs = nullptr;
                const std::vector<std::vector<int32_t>>* m2_reqs = nullptr;
                std::vector<RunResult>* results = nullptr;
                size_t begin = 0, end = 0;
                bool zskip = false;
                bool is_240 = false;
                uint64_t m2_max_steps = 1000000;
                {
                    std::unique_lock<std::mutex> lk(mu);
                    cv_e_start.wait(lk, [this]() { return e_start || stop.load(std::memory_order_acquire); });
                    if (stop.load(std::memory_order_acquire)) break;
                    e_start = false;
                    reqs = cur_reqs;
                    m2_reqs = cur_m2_reqs;
                    results = cur_results;
                    begin = slice_begin;
                    end = slice_end;
                    zskip = slice_zero_skip;
                    is_240 = slice_is_240;
                    m2_max_steps = slice_max_steps;
                }

                // Per-slice ZERO_SKIP tracker (must match ports, max_steps, AND clean halted previous result!)
                bool has_prev = false;
                size_t prev_idx = 0;
                uint64_t pushed_in_slice = p_completed.load(std::memory_order_acquire);

                if (is_240) {
                    for (size_t i = begin; i < end; ++i) {
                        const auto& inp = (*m2_reqs)[i];
                        if (zskip && has_prev && inp == (*m2_reqs)[prev_idx]) {
                            while (p_completed.load(std::memory_order_acquire) < pushed_in_slice) {
#if defined(__aarch64__)
                                asm volatile("yield");
#else
                                std::this_thread::yield();
#endif
                            }
                            if ((*results)[prev_idx].halted_cleanly && (*results)[prev_idx].status_trit >= 0) {
                                try {
                                    (*results)[i] = (*results)[prev_idx];
                                    zero_skips.fetch_add(1, std::memory_order_relaxed);
                                } catch (...) {
                                    (*results)[i].public_outputs.clear();
                                    (*results)[i].halted_cleanly = false;
                                    (*results)[i].trap = Trap::INVALID_OPCODE;
                                    (*results)[i].status_trit = -1;
                                    has_prev = false;
                                }
                                complete_one();
                                continue;
                            }
                            has_prev = false;
                        }

                        // E-Core (-1 Guard): strict bounds validation on all m2 input slots
                        bool ok = (inp.size() <= BANK_SIZE);
                        for (size_t k = 0; ok && k < inp.size(); ++k) {
                            if (inp[k] < WORD_MIN || inp[k] > WORD_MAX) ok = false;
                        }
                        e_runs.fetch_add(1, std::memory_order_relaxed);
                        if (!ok) {
                            has_prev = false;
                            RunResult veto{};
                            veto.halted_cleanly = false;
                            veto.trap = Trap::AIRLOCK_VIOLATION;
                            veto.status_trit = -1;
                            (*results)[i] = std::move(veto);
                            veto_cuts.fetch_add(1, std::memory_order_relaxed);
                            complete_one();
                            continue;
                        }

                        uint32_t h = head.load(std::memory_order_relaxed);
                        while (static_cast<uint32_t>(h - tail.load(std::memory_order_acquire)) >= RING_CAP) {
                            std::this_thread::yield();
                        }
                        Zone0Slot& slot = ring[h & RING_MASK];
                        slot.out_idx = i;
                        slot.guard_steps = 0;
                        slot.max_steps = m2_max_steps;
                        slot.guard_status = 1;
                        slot.m1_bank.fill(0);
                        slot.m2_bank.fill(0);
                        for (size_t k = 0; k < inp.size(); ++k) slot.m2_bank[k] = inp[k];
                        head.store(h + 1U, std::memory_order_seq_cst);
                        ++pushed_in_slice;

                        if (p_sleeping.load(std::memory_order_seq_cst)) {
                            std::lock_guard<std::mutex> lk(mu);
                            cv_p_wake.notify_one();
                        }
                        has_prev = true;
                        prev_idx = i;
                    }
                    continue;
                }

                for (size_t i = begin; i < end; ++i) {
                    const auto& req = (*reqs)[i];
                    if (zskip && has_prev &&
                        req.max_steps == (*reqs)[prev_idx].max_steps &&
                        ports_equal(req.ports, (*reqs)[prev_idx].ports)) {
                        // Strictly wait until P-Core has finished writing (*results)[prev_idx]
                        while (p_completed.load(std::memory_order_acquire) < pushed_in_slice) {
#if defined(__aarch64__)
                            asm volatile("yield");
#else
                            std::this_thread::yield();
#endif
                        }
                        if ((*results)[prev_idx].halted_cleanly && (*results)[prev_idx].status_trit >= 0) {
                            try {
                                (*results)[i] = (*results)[prev_idx];
                                zero_skips.fetch_add(1, std::memory_order_relaxed);
                            } catch (...) {
                                (*results)[i].public_outputs.clear();
                                (*results)[i].halted_cleanly = false;
                                (*results)[i].trap = Trap::INVALID_OPCODE;
                                (*results)[i].status_trit = -1;
                                has_prev = false;
                            }
                            complete_one();
                            continue;
                        }
                        // Previous P-Core action trapped/failed -> do NOT reuse via ZERO_SKIP!
                        has_prev = false;
                    }

                    RunResult r0{};
                    try {
                        guard_vm.reset_for_request();
                        guard_vm.airlock_ports = req.ports;
#if TIT_HAS_ARM64_JIT
                        r0 = TitJitArm64::run_compiled_shelf(
                            guard_vm, parent->compiled_, MASK_P0_GUARD, req.max_steps, false);
#else
                        r0 = run_wave_shelf_ptr(
                            guard_vm, parent->bundle_, parent->sh_, MASK_P0_GUARD, req.max_steps, false, false);
#endif
                    } catch (...) {
                        r0.halted_cleanly = false;
                        r0.trap = Trap::INVALID_OPCODE;
                        r0.status_trit = -1;
                    }
                    e_runs.fetch_add(1, std::memory_order_relaxed);

                    if (!r0.halted_cleanly || r0.status_trit < 0) {
                        // Zone 0 VETO CUT (-1): P-Core NEVER sees this request or wakes up!
                        has_prev = false;
                        (*results)[i] = std::move(r0);
                        veto_cuts.fetch_add(1, std::memory_order_relaxed);
                        complete_one();
                        continue;
                    }

                    // Lock-free push into Zone0Ring (spin briefly only if ring is full)
                    uint32_t h = head.load(std::memory_order_relaxed);
                    while (static_cast<uint32_t>(h - tail.load(std::memory_order_acquire)) >= RING_CAP) {
                        std::this_thread::yield();
                    }
                    Zone0Slot& slot = ring[h & RING_MASK];
                    slot.out_idx = i;
                    slot.guard_steps = r0.steps;
                    slot.max_steps = req.max_steps;
                    slot.guard_status = r0.status_trit;
                    slot.m1_bank = guard_vm.mem[1];
                    slot.m2_bank = guard_vm.mem[2];
                    // Dekker seq_cst fence pair with p_loop prevents ARM64 store-load lost wakeup
                    head.store(h + 1U, std::memory_order_seq_cst);
                    ++pushed_in_slice;

                    // Wake P-Core ONLY if it is currently sleeping on cv_p_wake
                    if (p_sleeping.load(std::memory_order_seq_cst)) {
                        std::lock_guard<std::mutex> lk(mu);
                        cv_p_wake.notify_one();
                    }

                    has_prev = true;
                    prev_idx = i;
                }
            }
        }

        void p_loop() {
#if TIT_HAS_APPLE_QOS
            pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
            qos_class_t q = QOS_CLASS_UNSPECIFIED;
            int rp = 0;
            p_qos_ok.store(pthread_get_qos_class_np(pthread_self(), &q, &rp) == 0 &&
                               q == QOS_CLASS_USER_INTERACTIVE,
                           std::memory_order_relaxed);
#elif defined(__linux__)
            char tname[16];
            std::snprintf(tname, sizeof(tname), "tit-bcore-p%zu", lane_id);
            (void)pthread_setname_np(pthread_self(), tname);
            // Best-effort 1:1 hardware core pinning on Linux (Action lanes on CPUs lane_count..2*lane_count-1)
            unsigned hw = std::thread::hardware_concurrency();
            const size_t p_cpu = parent->lane_count_ + lane_id;
            if (hw >= parent->lane_count_ * 2U && p_cpu < CPU_SETSIZE) {
                cpu_set_t cs;
                CPU_ZERO(&cs);
                CPU_SET(static_cast<int>(p_cpu), &cs);
                (void)pthread_setaffinity_np(pthread_self(), sizeof(cs), &cs);
            }
            // Linux thread naming/pinning is distinct from Apple QoS verification
            p_qos_ok.store(false, std::memory_order_relaxed);
#else
            p_qos_ok.store(false, std::memory_order_relaxed);
#endif
            p_ready.store(true, std::memory_order_release);

            const uint8_t action_mask_full = static_cast<uint8_t>(MASK_P1_CORE | MASK_P2_PUBLIC);
            uint32_t idle_spins = 0;

            while (!stop.load(std::memory_order_acquire)) {
                uint32_t t = tail.load(std::memory_order_relaxed);
                uint32_t h = head.load(std::memory_order_acquire);
                if (t == h) {
                    if (++idle_spins < 256) {
#if defined(__aarch64__)
                        asm volatile("yield");
#else
                        std::this_thread::yield();
#endif
                    } else {
                        // Sleep ONLY on actual Zone0Ring work or stop (seq_cst pairs with e_loop head.store)
                        std::unique_lock<std::mutex> lk(mu);
                        p_sleeping.store(true, std::memory_order_seq_cst);
                        cv_p_wake.wait(lk, [this]() {
                            return stop.load(std::memory_order_acquire) ||
                                   tail.load(std::memory_order_relaxed) != head.load(std::memory_order_seq_cst);
                        });
                        p_sleeping.store(false, std::memory_order_relaxed);
                        idle_spins = 0;
                    }
                    continue;
                }

                idle_spins = 0;
                const Zone0Slot& slot = ring[t & RING_MASK];
                const size_t out_idx = slot.out_idx;
                const uint64_t g_steps = slot.guard_steps;
                const uint64_t rem = (slot.max_steps > g_steps) ? (slot.max_steps - g_steps) : 0;
                const int8_t g_status = slot.guard_status;

                action_vm.reset_for_request();
                action_vm.mem[1] = slot.m1_bank;
                action_vm.mem[2] = slot.m2_bank;
                tail.store(t + 1U, std::memory_order_release);

                const uint8_t run_mask = slice_is_240 ? MASK_P2_PUBLIC : action_mask_full;
                RunResult r12{};
                try {
#if TIT_HAS_ARM64_JIT
                    r12 = TitJitArm64::run_compiled_shelf(
                        action_vm, parent->compiled_, run_mask, rem, false);
#else
                    r12 = run_wave_shelf_ptr(
                        action_vm, parent->bundle_, parent->sh_, run_mask, rem, false, false);
#endif
                } catch (...) {
                    r12.halted_cleanly = false;
                    r12.trap = Trap::INVALID_OPCODE;
                    r12.status_trit = -1;
                }
                r12.steps += g_steps;
                if (r12.halted_cleanly && g_status == 0 && r12.status_trit > 0) {
                    r12.status_trit = 0;
                }
                (*cur_results)[out_idx] = std::move(r12);
                p_runs.fetch_add(1, std::memory_order_relaxed);
                p_completed.fetch_add(1, std::memory_order_release);
                complete_one();
            }
        }
    };

    std::mutex batch_mu_;
    WaveBundle bundle_;
    uint8_t tower_id_ = 0;
    uint8_t shelf_f_ = 0;
    size_t lane_count_ = MAX_LANES;
    const ShelfWave* sh_ = nullptr;
#if TIT_HAS_ARM64_JIT
    TitJitArm64::CompiledShelf compiled_;
#endif
    std::array<std::unique_ptr<Lane>, MAX_LANES> lanes_;
};

// Official alias for the 4-Lane Lock-Free Dual-Rail M4 architecture
using TitBCore = DualRail4LaneM4;

}  // namespace tit
