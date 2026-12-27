#pragma once
// ============================================================================
// TiT B-core Generic Dual-Rail C++17 Header (Apple Silicon E-Core / P-Core & Linux)
// Copyright (c) 2026 ALAB / Eddy. Dual-Licensed: AGPL-3.0 OR Commercial.
//
// Drop-in header-only engine that lets any C++17 app explicitly split work across:
//   • -1 Rail (E-Cores / Guard CPUs):  guard_fn(const In&)  -> GuardVerdict
//   •  0 Gate (Lock-Free SPSC Ring):   Veto drop (-1) or Steady-State Zero-Skip (0)
//   • +1 Rail (P-Cores / Action CPUs): action_fn(const In&) -> Out
//
// Zero external dependencies (standard C++17 + pthreads).
// ============================================================================

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#if defined(__APPLE__)
#include <pthread.h>
#include <pthread/qos.h>
#define TIT_GENERIC_HAS_APPLE_QOS 1
#elif defined(__linux__)
#include <pthread.h>
#include <sched.h>
#define TIT_GENERIC_HAS_APPLE_QOS 0
#else
#define TIT_GENERIC_HAS_APPLE_QOS 0
#endif

namespace tit {

enum class GuardVerdict : int8_t {
    Veto = -1, // Dropped at E-Core Guard — never wakes P-Core Action lane
    Skip =  0, // Bypassed at Zone 0 Zero-Skip — cached clean output reused
    Pass =  1, // Clean — forwarded through lock-free ring to P-Core Action lane
};

template <typename Out>
struct GenericResult {
    Out          value{};
    GuardVerdict verdict = GuardVerdict::Veto;
};

struct GenericStats {
    uint64_t guard_runs  = 0;
    uint64_t action_runs = 0;
    uint64_t veto_cuts   = 0;
    uint64_t zero_skips  = 0;
    uint32_t e_qos_ok    = 0;
    uint32_t p_qos_ok    = 0;
    uint32_t lanes       = 0;
};

template <typename In, typename Out>
class GenericDualRail {
public:
    static constexpr size_t MAX_LANES = 4;
    static constexpr size_t RING_CAP  = 64; // Power-of-two lock-free SPSC ring
    static constexpr size_t RING_MASK = RING_CAP - 1;

    using GuardFn  = std::function<GuardVerdict(const In&)>;
    using ActionFn = std::function<Out(const In&)>;
    using EqualFn  = std::function<bool(const In&, const In&)>;

    static uint32_t detect_lanes(uint32_t requested = 0) {
        if (requested >= 1 && requested <= MAX_LANES) return requested;
        unsigned hw = std::thread::hardware_concurrency();
        if (hw < 2) return 1;
        uint32_t auto_l = static_cast<uint32_t>(hw / 2);
        return std::min<uint32_t>(static_cast<uint32_t>(MAX_LANES), std::max<uint32_t>(1, auto_l));
    }

    GenericDualRail(
        GuardFn guard_fn,
        ActionFn action_fn,
        uint32_t requested_lanes = 0,
        EqualFn equal_fn = [](const In& a, const In& b) { return a == b; })
        : guard_fn_(std::move(guard_fn)),
          action_fn_(std::move(action_fn)),
          equal_fn_(std::move(equal_fn)),
          num_lanes_(detect_lanes(requested_lanes))
    {
        for (uint32_t l = 0; l < num_lanes_; ++l) {
            lanes_[l] = std::make_unique<LaneState>();
            lanes_[l]->lane_id = l;
            lanes_[l]->guard_thread  = std::thread(&GenericDualRail::guard_loop, this, l);
            lanes_[l]->action_thread = std::thread(&GenericDualRail::action_loop, this, l);
        }
        // Wait for all worker threads to apply QoS/affinity and enter standby
        for (uint32_t l = 0; l < num_lanes_; ++l) {
            while (!lanes_[l]->guard_ready.load(std::memory_order_acquire) ||
                   !lanes_[l]->action_ready.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
        }
    }

    ~GenericDualRail() {
        stop_.store(true, std::memory_order_release);
        for (uint32_t l = 0; l < num_lanes_; ++l) {
            if (!lanes_[l]) continue;
            lanes_[l]->job_seq.fetch_add(1, std::memory_order_release);
            if (lanes_[l]->guard_thread.joinable())  lanes_[l]->guard_thread.join();
            if (lanes_[l]->action_thread.joinable()) lanes_[l]->action_thread.join();
        }
    }

    GenericDualRail(const GenericDualRail&) = delete;
    GenericDualRail& operator=(const GenericDualRail&) = delete;

    std::vector<GenericResult<Out>> execute_batch(
        const std::vector<In>& inputs,
        bool enable_zero_skip = false)
    {
        std::vector<GenericResult<Out>> outputs(inputs.size());
        if (inputs.empty()) return outputs;

        std::lock_guard<std::mutex> lock(batch_mu_);

        const size_t total = inputs.size();
        const uint32_t active = static_cast<uint32_t>(std::min<size_t>(num_lanes_, total));
        size_t cursor = 0;

        for (uint32_t l = 0; l < active; ++l) {
            size_t rem_items = total - cursor;
            uint32_t rem_lanes = active - l;
            size_t count = (rem_items + rem_lanes - 1) / rem_lanes;

            LaneState& st = *lanes_[l];
            st.in_ptr   = inputs.data();
            st.out_ptr  = outputs.data();
            st.start    = cursor;
            st.end      = cursor + count;
            st.zskip_on = enable_zero_skip;
            st.done.store(false, std::memory_order_relaxed);
            st.job_seq.fetch_add(1, std::memory_order_release);

            cursor += count;
        }

        // Wait for all active lanes to finish (Action thread sets done=true after last item)
        for (uint32_t l = 0; l < active; ++l) {
            LaneState& st = *lanes_[l];
            uint32_t spins = 0;
            while (!st.done.load(std::memory_order_acquire)) {
                if (++spins > 1000) {
                    std::this_thread::yield();
                    spins = 0;
                }
            }
        }
        return outputs;
    }

    GenericStats stats() const {
        GenericStats s{};
        s.lanes = num_lanes_;
        for (uint32_t l = 0; l < num_lanes_; ++l) {
            const LaneState& st = *lanes_[l];
            s.guard_runs  += st.guard_runs.load(std::memory_order_relaxed);
            s.action_runs += st.action_runs.load(std::memory_order_relaxed);
            s.veto_cuts   += st.veto_cuts.load(std::memory_order_relaxed);
            s.zero_skips  += st.zero_skips.load(std::memory_order_relaxed);
            s.e_qos_ok    += st.e_qos_ok.load(std::memory_order_relaxed) ? 1u : 0u;
            s.p_qos_ok    += st.p_qos_ok.load(std::memory_order_relaxed) ? 1u : 0u;
        }
        return s;
    }

private:
    struct RingEntry {
        size_t       index = 0;
        GuardVerdict tag   = GuardVerdict::Veto;
        bool         is_end_of_batch = false;
    };

    struct LaneState {
        uint32_t lane_id = 0;
        std::thread guard_thread;
        std::thread action_thread;

        std::atomic<bool> guard_ready{false};
        std::atomic<bool> action_ready{false};
        std::atomic<bool> e_qos_ok{false};
        std::atomic<bool> p_qos_ok{false};

        // Batch dispatch handoff
        const In*          in_ptr   = nullptr;
        GenericResult<Out>* out_ptr = nullptr;
        size_t             start    = 0;
        size_t             end      = 0;
        bool               zskip_on = false;

        alignas(64) std::atomic<uint64_t> job_seq{0};
        alignas(64) std::atomic<bool>     done{true};

        // Lock-Free SPSC Ring (Guard producer -> Action consumer)
        alignas(64) std::atomic<size_t> head{0};
        alignas(64) std::atomic<size_t> tail{0};
        alignas(64) std::array<RingEntry, RING_CAP> ring{};

        // Per-lane Zone 0 Zero-Skip cache (owned by Action thread)
        bool has_last_clean = false;
        In   last_clean_in{};
        Out  last_clean_out{};

        // Counters
        alignas(64) std::atomic<uint64_t> guard_runs{0};
        alignas(64) std::atomic<uint64_t> action_runs{0};
        alignas(64) std::atomic<uint64_t> veto_cuts{0};
        alignas(64) std::atomic<uint64_t> zero_skips{0};
    };

    void push_ring(LaneState& st, const RingEntry& entry) {
        size_t h = st.head.load(std::memory_order_relaxed);
        uint32_t spins = 0;
        while ((h - st.tail.load(std::memory_order_acquire)) >= RING_CAP) {
            if (++spins > 500) {
                std::this_thread::yield();
                spins = 0;
            }
        }
        st.ring[h & RING_MASK] = entry;
        st.head.store(h + 1, std::memory_order_release);
    }

    bool pop_ring(LaneState& st, RingEntry& out) {
        size_t t = st.tail.load(std::memory_order_relaxed);
        uint32_t spins = 0;
        while (t == st.head.load(std::memory_order_acquire)) {
            if (stop_.load(std::memory_order_acquire)) return false;
            if (++spins > 500) {
                std::this_thread::yield();
                spins = 0;
            }
        }
        out = st.ring[t & RING_MASK];
        st.tail.store(t + 1, std::memory_order_release);
        return true;
    }

    static bool pin_guard_thread(uint32_t lane_id) {
#if TIT_GENERIC_HAS_APPLE_QOS
        (void)lane_id;
        pthread_setname_np("tit_bcore_e_guard");
        return pthread_set_qos_class_self_np(QOS_CLASS_UTILITY, 0) == 0;
#elif defined(__linux__)
        pthread_setname_np(pthread_self(), "tit_bcore_guard");
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(lane_id, &set);
        return pthread_setaffinity_np(pthread_self(), sizeof(set), &set) == 0;
#else
        (void)lane_id;
        return false;
#endif
    }

    static bool pin_action_thread(uint32_t lane_id, uint32_t num_lanes) {
#if TIT_GENERIC_HAS_APPLE_QOS
        (void)lane_id;
        (void)num_lanes;
        pthread_setname_np("tit_bcore_p_action");
        return pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0) == 0;
#elif defined(__linux__)
        pthread_setname_np(pthread_self(), "tit_bcore_act");
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(num_lanes + lane_id, &set);
        return pthread_setaffinity_np(pthread_self(), sizeof(set), &set) == 0;
#else
        (void)lane_id;
        (void)num_lanes;
        return false;
#endif
    }

    void guard_loop(uint32_t lane_id) {
        LaneState& st = *lanes_[lane_id];
        st.e_qos_ok.store(pin_guard_thread(lane_id), std::memory_order_relaxed);
        st.guard_ready.store(true, std::memory_order_release);

        uint64_t seen_seq = 0;
        while (true) {
            uint32_t spins = 0;
            while (st.job_seq.load(std::memory_order_acquire) == seen_seq) {
                if (stop_.load(std::memory_order_acquire)) return;
                if (++spins > 500) {
                    std::this_thread::yield();
                    spins = 0;
                }
            }
            seen_seq = st.job_seq.load(std::memory_order_acquire);
            if (stop_.load(std::memory_order_acquire)) return;

            const In* in_ptr = st.in_ptr;
            GenericResult<Out>* out_ptr = st.out_ptr;
            const size_t s = st.start;
            const size_t e = st.end;

            uint64_t local_guard = 0;
            uint64_t local_veto  = 0;

            for (size_t i = s; i < e; ++i) {
                GuardVerdict v = guard_fn_(in_ptr[i]);
                ++local_guard;
                if (v == GuardVerdict::Veto) {
                    out_ptr[i].value   = Out{};
                    out_ptr[i].verdict = GuardVerdict::Veto;
                    ++local_veto;
                } else {
                    push_ring(st, RingEntry{i, v, false});
                }
            }

            st.guard_runs.fetch_add(local_guard, std::memory_order_relaxed);
            st.veto_cuts.fetch_add(local_veto, std::memory_order_relaxed);

            // Signal end-of-batch to paired Action lane
            push_ring(st, RingEntry{0, GuardVerdict::Pass, true});
        }
    }

    void action_loop(uint32_t lane_id) {
        LaneState& st = *lanes_[lane_id];
        st.p_qos_ok.store(pin_action_thread(lane_id, num_lanes_), std::memory_order_relaxed);
        st.action_ready.store(true, std::memory_order_release);

        while (true) {
            RingEntry entry{};
            if (!pop_ring(st, entry)) return;

            if (entry.is_end_of_batch) {
                st.done.store(true, std::memory_order_release);
                continue;
            }

            const In& item = st.in_ptr[entry.index];
            GenericResult<Out>& slot = st.out_ptr[entry.index];

            if (st.zskip_on && st.has_last_clean && equal_fn_(item, st.last_clean_in)) {
                slot.value   = st.last_clean_out;
                slot.verdict = GuardVerdict::Skip;
                st.zero_skips.fetch_add(1, std::memory_order_relaxed);
                continue;
            }

            Out res = action_fn_(item);
            slot.value   = res;
            slot.verdict = GuardVerdict::Pass;
            st.action_runs.fetch_add(1, std::memory_order_relaxed);

            if (st.zskip_on) {
                st.last_clean_in  = item;
                st.last_clean_out = std::move(res);
                st.has_last_clean = true;
            }
        }
    }

    GuardFn  guard_fn_;
    ActionFn action_fn_;
    EqualFn  equal_fn_;
    uint32_t num_lanes_ = 1;
    std::mutex batch_mu_;
    std::atomic<bool> stop_{false};
    std::array<std::unique_ptr<LaneState>, MAX_LANES> lanes_{};
};

} // namespace tit
