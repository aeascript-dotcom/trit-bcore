#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Opaque handle to a TiT B-core (4 E-Cores [-1 Guard] | Zone 0 Ring | 4 P-Cores [+1 ARM64 JIT]) instance
typedef struct TitBCoreHandle TitBCoreHandle;

typedef struct TitBCoreStatsC {
    uint64_t e_core_guard_runs;
    uint64_t p_core_action_runs;
    uint64_t zone0_veto_cuts;
    uint64_t zone0_zero_skips;
    uint32_t e_cores_qos_ok;
    uint32_t p_cores_qos_ok;
} TitBCoreStatsC;

// Return codes (0 = OK, < 0 = Fail-Closed error)
enum {
    TIT_BCORE_OK                =  0,
    TIT_BCORE_ERR_NULL_ARG      = -1,
    TIT_BCORE_ERR_BAD_RANGE     = -2,
    TIT_BCORE_ERR_INTERNAL      = -3,
    TIT_BCORE_ERR_PHASE_MASK    = -4,
};

// Create a TiT B-core handle from in-memory local .TiTF bytes (returns NULL on invalid .TiTF or missing shelf).
// Note: libtit_bcore.dylib intentionally keeps 0 Homebrew/OpenSSL dynamic dependencies; network-facing
// Ed25519-sealed .TiTFs verification is enforced by tit_tower_v1.
TitBCoreHandle* tit_bcore_create_from_titf(
    const uint8_t* titf_bytes,
    size_t titf_len,
    uint8_t tower_id,
    uint8_t shelf_f);

// Create a TiT B-core handle from a local .TiTF file path (B333T O_NOFOLLOW guarded read, returns NULL on error)
TitBCoreHandle* tit_bcore_create_from_titf_file(
    const char* titf_path,
    uint8_t tower_id,
    uint8_t shelf_f);

// Create a TiT B-core handle requiring an exact nonzero phase_mask match (e.g., MASK_P2_PUBLIC=4 for B7-only).
// Passing required_phase_mask == 0 fails closed (returns NULL).
TitBCoreHandle* tit_bcore_create_from_titf_checked(
    const uint8_t* titf_bytes,
    size_t titf_len,
    uint8_t tower_id,
    uint8_t shelf_f,
    uint8_t required_phase_mask);

// Destroy handle and cleanly join all 8 worker threads
void tit_bcore_destroy(TitBCoreHandle* h);

// Execute a 240°-only B7 batch (v1 ABI preserved: flat int32_t m2 inputs [count * slots_per_item] in [WORD_MIN, WORD_MAX]).
int32_t tit_bcore_exec_batch_240(
    TitBCoreHandle* h,
    const int32_t* flat_inputs,
    uint32_t count,
    uint32_t slots_per_item,
    uint8_t enable_zero_skip,
    uint64_t max_steps,
    int32_t* out_first_values,
    int8_t* out_statuses,
    uint8_t* out_halted);

// v2 ABI: adds optional out_output_counts[i] (may be NULL; distinguishes 0 outputs vs output==0).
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
    uint32_t* out_output_counts);

// Execute a full 3-Phase (0° Guard on 4 E-Cores -> Zone 0 -> 120°/240° JIT on 4 P-Cores) batch (v1 ABI preserved).
// flat_port_vals: [count * num_ports] (port indices port_base .. port_base+num_ports-1; max index BANK_SIZE-1,
//                 i.e. port_base + num_ports <= BANK_SIZE). Raw values are intentionally passed to 0° Guard on E-Core
//                 so out-of-range values trigger hardware VETO cuts instead of aborting the whole batch.
// flat_tainted:   optional [count * num_ports] (0=clean, 1=PII tainted); pass NULL if none tainted.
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
    uint8_t* out_halted);

// v2 ABI: adds optional out_output_counts[i] (may be NULL; distinguishes 0 outputs vs output==0).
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
    uint32_t* out_output_counts);

// Snapshot live B-core counters (E-core runs, P-core runs, Zone 0 VETO cuts, Zone 0 skips, QoS flags)
int32_t tit_bcore_get_stats(const TitBCoreHandle* h, TitBCoreStatsC* out_stats);

#ifdef __cplusplus
}
#endif
