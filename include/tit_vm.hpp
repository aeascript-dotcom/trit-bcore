#pragma once

#include "tit_core.hpp"

#include <array>
#include <cstdint>
#include <iostream>
#include <memory>
#include <queue>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace tit {

struct AirlockInput {
    int64_t raw_value = 0;
    bool tainted_pii = false;
};

struct RunResult {
    bool halted_cleanly = false;
    Trap trap = Trap::NONE;
    int8_t status_trit = 0;     // -1 VETO, 0 HOLD, +1 ALLOW
    uint8_t final_phase = 0;    // 0, 1, 2
    uint8_t final_shelf = 0;
    int32_t t0 = 0;
    uint64_t steps = 0;
    std::vector<int32_t> public_outputs;
    uint8_t final_tower = 0;
};

struct CallFrame {
    int32_t ret_pc = 0;
    uint8_t phase = 0;
};

struct CausalEdge {
    uint8_t src = 0;
    uint8_t dst = 0;
    uint8_t phase = 0;
};

// Lazy-allocated 4D/6D/9D state (0 B heap overhead when only v1.0 / Gear 4 runs)
struct Life9DState {
    std::unordered_map<uint16_t, int32_t> onion_slots;  // keyed by (phase << 8) | slot for strict phase isolation
    uint32_t onion_shells = 0;
    std::unordered_map<uint8_t, uint32_t> immune_memory;
    std::vector<CausalEdge> causal_edges;
    std::array<uint8_t, BANK_SIZE> shelf_min_phase;     // 255 = unset; O(1), zero rehash/iterator invalidation

    Life9DState() { shelf_min_phase.fill(255); }

    // Unbounded reachability over <= 243 shelves so cycles of ANY length (>27) are caught 100%
    bool has_path(uint8_t start, uint8_t target) const {
        if (start == target) return true;
        std::unordered_set<uint8_t> visited;
        std::queue<uint8_t> q;
        q.push(start);
        visited.insert(start);
        while (!q.empty()) {
            uint8_t cur = q.front();
            q.pop();
            for (const auto& e : causal_edges) {
                if (e.src != cur) continue;
                if (e.dst == target) return true;
                if (visited.insert(e.dst).second) {
                    q.push(e.dst);
                }
            }
        }
        return false;
    }

    // Phase-isolated bounded ripple: phase 2 (240°) NEVER sees 0°/120° causal edges
    int32_t ripple_count(uint8_t root, uint8_t min_phase) const {
        std::unordered_set<uint8_t> visited;
        std::queue<std::pair<uint8_t, int>> q;
        q.push({root, 0});
        visited.insert(root);
        int32_t affected = 0;
        while (!q.empty()) {
            auto [cur, depth] = q.front();
            q.pop();
            if (depth >= MAX_CAUSAL_DEPTH) continue;
            for (const auto& e : causal_edges) {
                if (e.phase < min_phase) continue;
                if (e.src != cur) continue;
                if (visited.insert(e.dst).second) {
                    ++affected;
                    q.push({e.dst, depth + 1});
                }
            }
        }
        return affected;
    }
};

class TritVM {
public:
    std::array<int32_t, NUM_REGS> regs{};
    std::array<std::array<int32_t, BANK_SIZE>, 3> mem{};
    int32_t pc = 0;
    uint8_t phase = 0;      // starts in 0° Guard
    uint8_t shelf = 0;
    uint8_t tower_id = 0;
    int8_t status = 1;      // +1 ALLOW
    bool port_missing = false;  // Sticky HOLD if any AIRLOCK_IN read an unset port
    uint8_t gear_mask = GEAR_TIT_3P;  // v1.0 default: Gear 4 only (0 B 9D overhead)
    bool human_approved = false;      // Gate 7 Sovereignty approval
    bool in_whatif_sandbox = false;   // Shadow sandbox: M0 write -> TRAP_WHATIF_MUTATION
    std::unique_ptr<Life9DState> life_state;  // Lazy-allocated ONLY when Gear 1/2/3 runs
    std::unordered_map<uint8_t, AirlockInput> airlock_ports;
    std::vector<int32_t> public_outputs;
    std::vector<CallFrame> call_stack;

    Life9DState& ensure_life_state() {
        if (!life_state) life_state = std::make_unique<Life9DState>();
        return *life_state;
    }

    void reset() {
        regs.fill(0);
        for (auto& bank : mem) bank.fill(0);
        pc = 0;
        phase = 0;
        shelf = 0;
        tower_id = 0;
        status = 1;
        port_missing = false;
        in_whatif_sandbox = false;
        life_state.reset();
        public_outputs.clear();
        call_stack.clear();
    }

    void clear_ports() {
        airlock_ports.clear();
    }

    void reset_for_request() {
        reset();
        human_approved = false;
        airlock_ports.clear();
    }

    void set_port(uint8_t port, int64_t val, bool tainted_pii = false) {
        airlock_ports[port] = AirlockInput{val, tainted_pii};
    }

    Trap exec_step(
        const Inst& ins,
        int32_t cur_pc,
        int32_t code_len,
        int32_t& next_pc,
        bool& halted,
        bool allow_phase_shelf) {
        halted = false;
        next_pc = cur_pc + 1;

        switch (static_cast<Op>(ins.op)) {
            case Op::HALT:
                halted = true;
                return Trap::NONE;

            case Op::LDI:
                if (ins.a >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                regs[ins.a] = decode_word_bytes(ins.b, ins.c, ins.d);
                return Trap::NONE;

            case Op::MOV:
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                regs[ins.a] = regs[ins.b];
                return Trap::NONE;

            case Op::TADD:
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                regs[ins.a] = clamp_word(static_cast<int64_t>(regs[ins.b]) + static_cast<int64_t>(regs[ins.c]));
                return Trap::NONE;

            case Op::TSUB:
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                regs[ins.a] = clamp_word(static_cast<int64_t>(regs[ins.b]) - static_cast<int64_t>(regs[ins.c]));
                return Trap::NONE;

            case Op::TMUL:
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                regs[ins.a] = clamp_word(static_cast<int64_t>(regs[ins.b]) * static_cast<int64_t>(regs[ins.c]));
                return Trap::NONE;

            case Op::TNOT:
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                regs[ins.a] = trit_not(regs[ins.b]);
                return Trap::NONE;

            case Op::TMIN:
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                regs[ins.a] = trit_min(regs[ins.b], regs[ins.c]);
                return Trap::NONE;

            case Op::TMAX:
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                regs[ins.a] = trit_max(regs[ins.b], regs[ins.c]);
                return Trap::NONE;

            case Op::TCMP:
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                regs[ins.a] = (regs[ins.b] < regs[ins.c]) ? -1 : ((regs[ins.b] > regs[ins.c]) ? 1 : 0);
                return Trap::NONE;

            case Op::TSIGN:
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                regs[ins.a] = sign_trit(regs[ins.b]);
                return Trap::NONE;

            case Op::TROT: {
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                int32_t dir = decode_tryte(ins.c);
                regs[ins.a] = trit_rot(regs[ins.b], sign_trit(dir));
                return Trap::NONE;
            }

            case Op::BR3: {
                if (ins.a >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                int8_t s = sign_trit(regs[ins.a]);
                int32_t rel = (s < 0) ? decode_tryte(ins.b) : ((s == 0) ? decode_tryte(ins.c) : decode_tryte(ins.d));
                next_pc = cur_pc + rel;
                return Trap::NONE;
            }

            case Op::JMP:
                next_pc = cur_pc + decode_tryte(ins.a);
                return Trap::NONE;

            case Op::SHELF:
                if (!allow_phase_shelf) return Trap::INVALID_OPCODE;
                if (ins.b > MAX_TOWER_ID) return Trap::INVALID_REG_OR_ADDR;
                shelf = ins.a;
                tower_id = ins.b;
                return Trap::NONE;

            case Op::PHASE:
                if (!allow_phase_shelf) return Trap::INVALID_OPCODE;
                if (ins.a > 2) return Trap::INVALID_REG_OR_ADDR;
                if (ins.a < phase) return Trap::PRIVILEGE_ESCALATION;
                if (!call_stack.empty()) return Trap::PHASE_VIOLATION;
                // Zero-Leak on any one-way phase drop (0°->120°, 120°->240°, 0°->240°):
                // clear all scratch registers t0..t8 so prior phase values never leak.
                if (ins.a > phase) {
                    regs.fill(0);
                }
                phase = ins.a;
                return Trap::NONE;

            case Op::LOAD:
                if (ins.a >= NUM_REGS || ins.b > 2 || ins.c >= BANK_SIZE) {
                    return Trap::INVALID_REG_OR_ADDR;
                }
                if (ins.b < phase) {
                    return Trap::PHASE_VIOLATION;
                }
                regs[ins.a] = mem[ins.b][ins.c];
                return Trap::NONE;

            case Op::STORE:
                if (ins.a > 2 || ins.b >= BANK_SIZE || ins.c >= NUM_REGS) {
                    return Trap::INVALID_REG_OR_ADDR;
                }
                if (in_whatif_sandbox && ins.a == 0) {
                    return Trap::WHATIF_MUTATION;
                }
                if (ins.a < phase) {
                    return Trap::PHASE_VIOLATION;
                }
                mem[ins.a][ins.b] = regs[ins.c];
                return Trap::NONE;

            case Op::AIRLOCK_IN: {
                if (ins.a >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                if (phase != 0) return Trap::AIRLOCK_VIOLATION;
                auto it = airlock_ports.find(ins.b);
                if (it == airlock_ports.end()) {
                    regs[ins.a] = 0;
                    port_missing = true;
                    if (status > 0) status = 0;  // Sticky HOLD (never overwrite VETO -1)
                } else if (it->second.tainted_pii ||
                           it->second.raw_value < WORD_MIN ||
                           it->second.raw_value > WORD_MAX) {
                    regs[ins.a] = 0;
                    status = -1;  // Fail-Closed VETO (B333T Zero-PII / Bounds block)
                    return Trap::AIRLOCK_VIOLATION;
                } else {
                    regs[ins.a] = static_cast<int32_t>(it->second.raw_value);
                    if (status >= 0 && !port_missing) status = 1;  // ALLOW only if no prior VETO or HOLD
                }
                return Trap::NONE;
            }

            case Op::AIRLOCK_OUT:
                if (ins.a >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                if (phase != 2) return Trap::AIRLOCK_VIOLATION;
                if (status < 0) return Trap::AIRLOCK_VIOLATION;
                public_outputs.push_back(regs[ins.a]);
                return Trap::NONE;

            case Op::CALL: {
                if (call_stack.size() >= MAX_CALL_DEPTH) return Trap::STACK_OVERFLOW;
                int32_t target = cur_pc + decode_tryte(ins.a);
                if (target < 0 || target >= code_len) return Trap::PC_OUT_OF_BOUNDS;
                call_stack.push_back(CallFrame{cur_pc + 1, phase});
                next_pc = target;
                return Trap::NONE;
            }

            case Op::RET: {
                if (call_stack.empty()) return Trap::STACK_UNDERFLOW;
                CallFrame fr = call_stack.back();
                call_stack.pop_back();
                if (fr.phase != phase) return Trap::PHASE_VIOLATION;
                next_pc = fr.ret_pc;
                return Trap::NONE;
            }

            case Op::TFMUL:
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                regs[ins.a] = clamp_word((static_cast<int64_t>(regs[ins.b]) * static_cast<int64_t>(regs[ins.c])) / FIXED_SCALE);
                return Trap::NONE;

            case Op::TFDIV:
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                if (regs[ins.c] == 0) return Trap::DIV_BY_ZERO;
                regs[ins.a] = clamp_word((static_cast<int64_t>(regs[ins.b]) * static_cast<int64_t>(FIXED_SCALE)) / static_cast<int64_t>(regs[ins.c]));
                return Trap::NONE;

            case Op::TABS: {
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                int64_t v = regs[ins.b];
                regs[ins.a] = clamp_word(v < 0 ? -v : v);
                return Trap::NONE;
            }

            case Op::TCLAMP: {
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                int32_t lo = regs[ins.b];
                int32_t hi = regs[ins.c];
                if (lo > hi) {
                    int32_t tmp = lo;
                    lo = hi;
                    hi = tmp;
                }
                int32_t v = regs[ins.a];
                if (v < lo) v = lo;
                else if (v > hi) v = hi;
                regs[ins.a] = v;
                return Trap::NONE;
            }

            case Op::ONION_STEP: {
                if ((gear_mask & GEAR_4D) == 0) return Trap::UNENGAGED_GEAR;
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= BANK_SIZE) return Trap::INVALID_REG_OR_ADDR;
                auto& ls = ensure_life_state();
                uint16_t key = static_cast<uint16_t>((static_cast<uint16_t>(phase) << 8) | ins.c);
                auto it = ls.onion_slots.find(key);
                int32_t val = regs[ins.b];
                if (it == ls.onion_slots.end() || it->second != val) {
                    ls.onion_slots[key] = val;
                    ++ls.onion_shells;
                    regs[ins.a] = 1;  // Delta != 0 -> grew new shell
                } else {
                    regs[ins.a] = 0;  // Delta == 0 -> Zero-Skip
                }
                return Trap::NONE;
            }

            case Op::MOLT_GUARD: {
                if ((gear_mask & GEAR_4D) == 0) return Trap::UNENGAGED_GEAR;
                if (phase == 2) return Trap::PHASE_VIOLATION;
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= BANK_SIZE) return Trap::INVALID_REG_OR_ADDR;
                auto& ls = ensure_life_state();
                if (regs[ins.b] < 0) {
                    ++ls.immune_memory[ins.c];
                    regs[ins.a] = -1;  // Auto-Molt triggered + Immune Memory recorded
                } else {
                    regs[ins.a] = 1;
                }
                return Trap::NONE;
            }

            case Op::DRIFT_WATCH: {
                if ((gear_mask & GEAR_6D) == 0) return Trap::UNENGAGED_GEAR;
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                int64_t dv = regs[ins.b];
                if (dv < 0) dv = -dv;
                int64_t th = regs[ins.c];
                if (th < 0) th = -th;
                regs[ins.a] = (dv > th) ? -1 : ((dv == th) ? 0 : 1);
                return Trap::NONE;
            }

            case Op::CAUSE_LINK: {
                if ((gear_mask & GEAR_9D) == 0) return Trap::UNENGAGED_GEAR;
                if (ins.a >= NUM_REGS || ins.b >= BANK_SIZE || ins.c >= BANK_SIZE) return Trap::INVALID_REG_OR_ADDR;
                if (ins.b == ins.c) return Trap::CAUSAL_CYCLE;
                auto& ls = ensure_life_state();
                // Strict phase isolation: later (less-privileged) phase cannot link to earlier-phase shelves
                if (ls.shelf_min_phase[ins.b] != 255 && phase > ls.shelf_min_phase[ins.b]) {
                    return Trap::PHASE_VIOLATION;
                }
                if (ls.shelf_min_phase[ins.c] != 255 && phase > ls.shelf_min_phase[ins.c]) {
                    return Trap::PHASE_VIOLATION;
                }
                if (ls.has_path(ins.c, ins.b)) {
                    return Trap::CAUSAL_CYCLE;
                }
                bool dup = false;
                for (const auto& e : ls.causal_edges) {
                    if (e.src == ins.b && e.dst == ins.c && e.phase == phase) {
                        dup = true;
                        break;
                    }
                }
                if (!dup) {
                    ls.causal_edges.push_back(CausalEdge{ins.b, ins.c, phase});
                }
                if (ls.shelf_min_phase[ins.b] == 255 || phase < ls.shelf_min_phase[ins.b]) {
                    ls.shelf_min_phase[ins.b] = phase;
                }
                if (ls.shelf_min_phase[ins.c] == 255 || phase < ls.shelf_min_phase[ins.c]) {
                    ls.shelf_min_phase[ins.c] = phase;
                }
                regs[ins.a] = 1;
                return Trap::NONE;
            }

            case Op::CAUSE_RIPPLE: {
                if ((gear_mask & GEAR_9D) == 0) return Trap::UNENGAGED_GEAR;
                if (ins.a >= NUM_REGS || ins.b >= BANK_SIZE || ins.c >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                auto& ls = ensure_life_state();
                int32_t affected = ls.ripple_count(ins.b, phase);
                regs[ins.a] = (regs[ins.c] == 0) ? 0 : affected;
                return Trap::NONE;
            }

            case Op::WHATIF_FORK: {
                if ((gear_mask & GEAR_9D) == 0) return Trap::UNENGAGED_GEAR;
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                // Evaluate ALL 3 branches (-1, 0, +1) on shadow snapshot; real mem[0..2] strictly untouched
                auto shadow_m1 = mem[1];
                auto shadow_m2 = mem[2];
                int64_t base_val = regs[ins.c];
                shadow_m1[0] = clamp_word(base_val - (base_val / 4));  // branch -1
                shadow_m1[1] = clamp_word(base_val);                   // branch  0
                shadow_m1[2] = clamp_word(base_val + (base_val / 4));  // branch +1
                shadow_m2[0] = shadow_m1[0];
                shadow_m2[1] = shadow_m1[1];
                shadow_m2[2] = shadow_m1[2];
                int8_t br = sign_trit(regs[ins.b]);
                regs[ins.a] = shadow_m2[static_cast<size_t>(br + 1)];
                return Trap::NONE;
            }

            case Op::CONTRACT_CHK: {
                if (ins.a >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                if (regs[ins.a] <= 0) return Trap::CONTRACT_VIOLATION;
                return Trap::NONE;
            }

            case Op::SOVEREIGN_GATE: {
                if (ins.a >= NUM_REGS || ins.b >= NUM_REGS) return Trap::INVALID_REG_OR_ADDR;
                if (regs[ins.a] != 0 && (!human_approved || regs[ins.b] != 1)) {
                    return Trap::SOVEREIGNTY_VETO;
                }
                return Trap::NONE;
            }

            case Op::TADD30:
            case Op::TSUB30:
            case Op::TMUL30: {
                if (ins.a >= NUM_REGS - 1 || ins.b >= NUM_REGS - 1 || ins.c >= NUM_REGS - 1) {
                    return Trap::INVALID_REG_OR_ADDR;
                }
                int64_t x = unpack_word30_pair(regs[ins.b], regs[ins.b + 1]);
                int64_t y = unpack_word30_pair(regs[ins.c], regs[ins.c + 1]);
                int64_t r = 0;
                if (static_cast<Op>(ins.op) == Op::TADD30) {
                    r = x + y;
                } else if (static_cast<Op>(ins.op) == Op::TSUB30) {
                    r = x - y;
                } else {
                    __int128 prod = static_cast<__int128>(x) * static_cast<__int128>(y);
                    if (prod > WORD30_MAX) r = WORD30_MAX;
                    else if (prod < WORD30_MIN) r = WORD30_MIN;
                    else r = static_cast<int64_t>(prod);
                }
                pack_word30_pair(r, regs[ins.a], regs[ins.a + 1]);
                return Trap::NONE;
            }

            default:
                return Trap::INVALID_OPCODE;
        }
    }

    RunResult run(const Program& prog, uint64_t max_steps = 1000000, bool trace = false) {
        reset();
        shelf = prog.default_shelf;
        tower_id = prog.default_tower;
        RunResult res{};
        const int32_t code_len = static_cast<int32_t>(prog.code.size());

        auto fail_trap = [&](Trap t) -> RunResult {
            status = -1;
            res.halted_cleanly = false;
            res.trap = t;
            res.status_trit = -1;
            res.final_phase = phase;
            res.final_shelf = shelf;
            res.final_tower = tower_id;
            res.t0 = regs[0];
            public_outputs.clear();
            res.public_outputs.clear();
            return res;
        };

        while (res.steps < max_steps) {
            if (pc < 0 || pc >= code_len) {
                return fail_trap(Trap::PC_OUT_OF_BOUNDS);
            }
            const Inst& ins = prog.code[static_cast<size_t>(pc)];
            if (ins.op > TRYTE_MAX_BYTE || ins.a > TRYTE_MAX_BYTE || ins.b > TRYTE_MAX_BYTE ||
                ins.c > TRYTE_MAX_BYTE || ins.d > TRYTE_MAX_BYTE || ins.e > TRYTE_MAX_BYTE) {
                return fail_trap(Trap::BAD_BASE3_BYTE);
            }

            if (trace) {
                std::cerr << "[pc=" << pc << " ph=" << static_cast<int>(phase)
                          << " tw=" << static_cast<int>(tower_id)
                          << " sh=" << static_cast<int>(shelf) << " st=" << static_cast<int>(status)
                          << "] op=" << static_cast<int>(ins.op) << "\n";
            }

            ++res.steps;
            int32_t next_pc = pc + 1;
            bool halted = false;
            Trap tr = exec_step(ins, pc, code_len, next_pc, halted, true);
            if (tr != Trap::NONE) return fail_trap(tr);
            if (halted) {
                res.halted_cleanly = true;
                res.trap = Trap::NONE;
                res.status_trit = status;
                res.final_phase = phase;
                res.final_shelf = shelf;
                res.final_tower = tower_id;
                res.t0 = regs[0];
                res.public_outputs = public_outputs;
                return res;
            }
            pc = next_pc;
        }

        return fail_trap(Trap::STEP_LIMIT_EXCEEDED);
    }
};

}  // namespace tit
