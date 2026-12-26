#include "tit_bcore_c_api.h"
#include "tit_b333t_ports.hpp"
#include "tit_dual_rail_m4.hpp"
#include "tit_titf.hpp"

#include <memory>
#include <vector>

struct TitBCoreHandle {
    std::unique_ptr<tit::TitBCore> engine;
    uint8_t phase_mask = 0;
};

namespace {

constexpr uint32_t MAX_C_API_BATCH = 65536U;
constexpr uint64_t MAX_C_API_TOTAL_SLOTS = 1048576ULL;  // 4 MiB flat int32 ceiling per call
constexpr size_t MAX_C_API_TITF_BYTES = 1024U * 1024U;  // 1 MiB ceiling

const tit::ShelfWave* find_shelf_in_bundle(const tit::WaveBundle& bundle, uint8_t tower_id, uint8_t shelf_f) {
    for (const auto& s : bundle.shelves) {
        if (s.tower_id == tower_id && s.shelf_f == shelf_f) {
            return &s;
        }
    }
    return nullptr;
}

TitBCoreHandle* create_handle_internal(
    const uint8_t* titf_bytes,
    size_t titf_len,
    uint8_t tower_id,
    uint8_t shelf_f,
    bool enforce_mask,
    uint8_t required_phase_mask) {
    if (!titf_bytes || titf_len == 0 || titf_len > MAX_C_API_TITF_BYTES) {
        return nullptr;
    }
    if (enforce_mask && required_phase_mask == 0) {
        return nullptr;
    }
    try {
        std::vector<uint8_t> buf(titf_bytes, titf_bytes + titf_len);
        if (!tit::is_titf_magic(buf)) {
            return nullptr;
        }
        auto info = tit::decode_titf(buf);
        const tit::ShelfWave* sh = find_shelf_in_bundle(info.bundle, tower_id, shelf_f);
        if (!sh) {
            return nullptr;
        }
        uint8_t shelf_pm = 0;
        if (!sh->rails[0].empty()) shelf_pm |= tit::MASK_P0_GUARD;
        if (!sh->rails[1].empty()) shelf_pm |= tit::MASK_P1_CORE;
        if (!sh->rails[2].empty()) shelf_pm |= tit::MASK_P2_PUBLIC;
        shelf_pm &= info.bundle.phase_mask;
        if (shelf_pm == 0) {
            return nullptr;
        }
        if (enforce_mask && shelf_pm != required_phase_mask) {
            return nullptr;
        }
        auto h = std::make_unique<TitBCoreHandle>();
        h->phase_mask = shelf_pm;
        h->engine = std::make_unique<tit::TitBCore>(info.bundle, tower_id, shelf_f);
        return h.release();
    } catch (...) {
        return nullptr;
    }
}

}  // namespace

extern "C" {

TitBCoreHandle* tit_bcore_create_from_titf_checked(
    const uint8_t* titf_bytes,
    size_t titf_len,
    uint8_t tower_id,
    uint8_t shelf_f,
    uint8_t required_phase_mask) {
    return create_handle_internal(titf_bytes, titf_len, tower_id, shelf_f, true, required_phase_mask);
}

TitBCoreHandle* tit_bcore_create_from_titf(
    const uint8_t* titf_bytes,
    size_t titf_len,
    uint8_t tower_id,
    uint8_t shelf_f) {
    return create_handle_internal(titf_bytes, titf_len, tower_id, shelf_f, false, 0);
}

TitBCoreHandle* tit_bcore_create_from_titf_file(
    const char* titf_path,
    uint8_t tower_id,
    uint8_t shelf_f) {
    if (!titf_path || titf_path[0] == '\0') return nullptr;
    try {
        auto f = tit::b333t_read_regular_nofollow(titf_path, MAX_C_API_TITF_BYTES);
        if (!f.ok || f.data.empty()) return nullptr;
        return tit_bcore_create_from_titf(f.data.data(), f.data.size(), tower_id, shelf_f);
    } catch (...) {
        return nullptr;
    }
}

void tit_bcore_destroy(TitBCoreHandle* h) {
    try {
        delete h;
    } catch (...) {
    }
}

int32_t tit_bcore_exec_batch_240_v2(
    TitBCoreHandle* h,
    const int32_t* flat_inputs,
    uint32_t count,
    uint32_t slots_per_item,
    uint8_t enable_zero_skip,
    uint64_t max_steps,
    int32_t* out_first_values,
    int8_t* out_statuses,
    uint8_t* out_halted,
    uint32_t* out_output_counts) {
    if (!h || !h->engine || !flat_inputs || !out_first_values || !out_statuses || !out_halted) {
        return TIT_BCORE_ERR_NULL_ARG;
    }
    if ((h->phase_mask & tit::MASK_P2_PUBLIC) == 0) {
        return TIT_BCORE_ERR_PHASE_MASK;
    }
    if (count == 0 || count > MAX_C_API_BATCH || slots_per_item == 0 || slots_per_item > tit::BANK_SIZE ||
        static_cast<uint64_t>(count) * static_cast<uint64_t>(slots_per_item) > MAX_C_API_TOTAL_SLOTS) {
        return TIT_BCORE_ERR_BAD_RANGE;
    }
    try {
        std::vector<std::vector<int32_t>> inputs(count, std::vector<int32_t>(slots_per_item, 0));
        for (uint32_t i = 0; i < count; ++i) {
            const int32_t* row = flat_inputs + static_cast<size_t>(i) * slots_per_item;
            for (uint32_t k = 0; k < slots_per_item; ++k) {
                const int32_t v = row[k];
                if (v < tit::WORD_MIN || v > tit::WORD_MAX) {
                    return TIT_BCORE_ERR_BAD_RANGE;
                }
                inputs[i][k] = v;
            }
        }
        auto res = h->engine->execute_batch_240(inputs, enable_zero_skip != 0, max_steps == 0 ? 1000000ULL : max_steps);
        for (uint32_t i = 0; i < count; ++i) {
            out_first_values[i] = res[i].public_outputs.empty() ? 0 : res[i].public_outputs[0];
            out_statuses[i] = res[i].status_trit;
            out_halted[i] = res[i].halted_cleanly ? 1U : 0U;
            if (out_output_counts) {
                out_output_counts[i] = static_cast<uint32_t>(res[i].public_outputs.size());
            }
        }
        return TIT_BCORE_OK;
    } catch (...) {
        return TIT_BCORE_ERR_INTERNAL;
    }
}

int32_t tit_bcore_exec_batch_240(
    TitBCoreHandle* h,
    const int32_t* flat_inputs,
    uint32_t count,
    uint32_t slots_per_item,
    uint8_t enable_zero_skip,
    uint64_t max_steps,
    int32_t* out_first_values,
    int8_t* out_statuses,
    uint8_t* out_halted) {
    return tit_bcore_exec_batch_240_v2(
        h, flat_inputs, count, slots_per_item, enable_zero_skip, max_steps,
        out_first_values, out_statuses, out_halted, nullptr);
}

int32_t tit_bcore_exec_batch_3p_v2(
    TitBCoreHandle* h,
    const int32_t* flat_port_vals,
    const uint8_t* flat_tainted,
    uint32_t count,
    uint32_t num_ports,
    uint8_t port_base,
    uint8_t enable_zero_skip,
    uint64_t max_steps,
    int32_t* out_first_values,
    int8_t* out_statuses,
    uint8_t* out_halted,
    uint32_t* out_output_counts) {
    if (!h || !h->engine || !flat_port_vals || !out_first_values || !out_statuses || !out_halted) {
        return TIT_BCORE_ERR_NULL_ARG;
    }
    if ((h->phase_mask & tit::MASK_P0_GUARD) == 0 ||
        (h->phase_mask & (tit::MASK_P1_CORE | tit::MASK_P2_PUBLIC)) == 0) {
        return TIT_BCORE_ERR_PHASE_MASK;
    }
    if (count == 0 || count > MAX_C_API_BATCH || num_ports == 0 || num_ports > tit::BANK_SIZE ||
        static_cast<uint64_t>(port_base) + static_cast<uint64_t>(num_ports) > tit::BANK_SIZE ||
        static_cast<uint64_t>(count) * static_cast<uint64_t>(num_ports) > MAX_C_API_TOTAL_SLOTS) {
        return TIT_BCORE_ERR_BAD_RANGE;
    }
    try {
        const uint64_t eff_steps = (max_steps == 0) ? 1000000ULL : max_steps;
        std::vector<tit::DualRailBatchReq> reqs(count);
        for (uint32_t i = 0; i < count; ++i) {
            reqs[i].max_steps = eff_steps;
            const size_t base_off = static_cast<size_t>(i) * num_ports;
            for (uint32_t p = 0; p < num_ports; ++p) {
                const uint8_t port_id = static_cast<uint8_t>(port_base + p);
                const bool tainted = (flat_tainted != nullptr) && (flat_tainted[base_off + p] != 0);
                reqs[i].ports[port_id] = tit::AirlockInput{flat_port_vals[base_off + p], tainted};
            }
        }
        auto res = h->engine->execute_batch(reqs, enable_zero_skip != 0);
        for (uint32_t i = 0; i < count; ++i) {
            out_first_values[i] = res[i].public_outputs.empty() ? 0 : res[i].public_outputs[0];
            out_statuses[i] = res[i].status_trit;
            out_halted[i] = res[i].halted_cleanly ? 1U : 0U;
            if (out_output_counts) {
                out_output_counts[i] = static_cast<uint32_t>(res[i].public_outputs.size());
            }
        }
        return TIT_BCORE_OK;
    } catch (...) {
        return TIT_BCORE_ERR_INTERNAL;
    }
}

int32_t tit_bcore_exec_batch_3p(
    TitBCoreHandle* h,
    const int32_t* flat_port_vals,
    const uint8_t* flat_tainted,
    uint32_t count,
    uint32_t num_ports,
    uint8_t port_base,
    uint8_t enable_zero_skip,
    uint64_t max_steps,
    int32_t* out_first_values,
    int8_t* out_statuses,
    uint8_t* out_halted) {
    return tit_bcore_exec_batch_3p_v2(
        h, flat_port_vals, flat_tainted, count, num_ports, port_base,
        enable_zero_skip, max_steps, out_first_values, out_statuses, out_halted, nullptr);
}

int32_t tit_bcore_get_stats(const TitBCoreHandle* h, TitBCoreStatsC* out_stats) {
    if (!h || !h->engine || !out_stats) return TIT_BCORE_ERR_NULL_ARG;
    try {
        auto s = h->engine->stats();
        out_stats->e_core_guard_runs = s.e_core_guard_runs;
        out_stats->p_core_action_runs = s.p_core_action_runs;
        out_stats->zone0_veto_cuts = s.zone0_veto_cuts;
        out_stats->zone0_zero_skips = s.zone0_zero_skips;
        out_stats->e_cores_qos_ok = s.e_cores_qos_ok;
        out_stats->p_cores_qos_ok = s.p_cores_qos_ok;
        return TIT_BCORE_OK;
    } catch (...) {
        return TIT_BCORE_ERR_INTERNAL;
    }
}

}  // extern "C"
