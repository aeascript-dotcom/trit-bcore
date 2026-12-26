#pragma once

#include "tit_asm.hpp"
#include "tit_vm.hpp"

#include <array>
#include <cstdint>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace tit {

constexpr uint8_t MASK_P0_GUARD  = 1;  // 0°
constexpr uint8_t MASK_P1_CORE   = 2;  // 120°
constexpr uint8_t MASK_P2_PUBLIC = 4;  // 240° (B7)
constexpr uint8_t MASK_ALL_3P    = 7;  // 0° + 120° + 240°

struct ShelfWave {
    uint8_t shelf_f = 0;
    uint8_t tower_id = 0;
    std::array<std::vector<Inst>, 3> rails;  // [0]=0° Guard, [1]=120° Core, [2]=240° Public

    size_t phase_bytes(int ph) const { return rails[static_cast<size_t>(ph)].size() * INST_BYTES; }
};

struct WaveBundle {
    uint8_t phase_mask = MASK_ALL_3P;
    std::vector<ShelfWave> shelves;

    const ShelfWave* find_shelf(uint8_t f) const {
        for (const auto& s : shelves) {
            if (s.tower_id == 0 && s.shelf_f == f) return &s;
        }
        for (const auto& s : shelves) {
            if (s.shelf_f == f) return &s;
        }
        return nullptr;
    }

    const ShelfWave* find_shelf(uint8_t tower_id, uint8_t f) const {
        for (const auto& s : shelves) {
            if (s.tower_id == tower_id && s.shelf_f == f) return &s;
        }
        return nullptr;
    }

    size_t total_phase_bytes(int ph) const {
        size_t sum = 0;
        for (const auto& s : shelves) sum += s.phase_bytes(ph);
        return sum;
    }
};

// Serialize Multi-Shelf 3-Phase Wave (.titw) — 100% Pure Base-3 (every byte <= 242!)
inline std::vector<uint8_t> serialize_wave(const WaveBundle& bundle) {
    if (bundle.phase_mask > MASK_ALL_3P) {
        throw std::out_of_range("invalid wave phase_mask");
    }
    constexpr size_t MAX_WAVE_SHELVES = 243ULL * 243ULL - 1ULL;
    if (bundle.shelves.size() > MAX_WAVE_SHELVES) {
        throw std::out_of_range("too many shelves (>59048)");
    }
    bool has_tower = false;
    for (const auto& sh : bundle.shelves) {
        if (sh.tower_id > MAX_TOWER_ID) throw std::out_of_range("tower_id > 80");
        if (sh.shelf_f > TRYTE_MAX_BYTE) throw std::out_of_range("shelf_f > 242");
        if (sh.tower_id != 0) has_tower = true;
    }
    bool use_2t_ext = has_tower || (bundle.shelves.size() > TRYTE_MAX_BYTE);

    std::vector<uint8_t> out;
    // Header (9 bytes, all <= 242): "TITW2" + mask + n_lo + ext_flag(0|1) + n_hi
    out.push_back('T');
    out.push_back('I');
    out.push_back('T');
    out.push_back('W');
    out.push_back('2');
    out.push_back(bundle.phase_mask);
    out.push_back(static_cast<uint8_t>(bundle.shelves.size() % 243));
    out.push_back(use_2t_ext ? 1 : 0);
    out.push_back(static_cast<uint8_t>(bundle.shelves.size() / 243));

    for (const auto& sh : bundle.shelves) {
        if (use_2t_ext) out.push_back(sh.tower_id);
        out.push_back(sh.shelf_f);
        for (int ph = 0; ph < 3; ++ph) {
            bool keep = (bundle.phase_mask & (1u << ph)) != 0;
            size_t cnt = keep ? sh.rails[static_cast<size_t>(ph)].size() : 0;
            auto lb = encode_word_bytes(static_cast<int32_t>(cnt));
            out.push_back(lb[0]);
            out.push_back(lb[1]);
            out.push_back(lb[2]);
        }
        for (int ph = 0; ph < 3; ++ph) {
            bool keep = (bundle.phase_mask & (1u << ph)) != 0;
            if (!keep) continue;
            for (const auto& ins : sh.rails[static_cast<size_t>(ph)]) {
                out.push_back(ins.op);
                out.push_back(ins.a);
                out.push_back(ins.b);
                out.push_back(ins.c);
                out.push_back(ins.d);
                out.push_back(ins.e);
            }
        }
    }

    if (count_bad_base3_bytes(out) != 0) {
        throw std::runtime_error("serialized .titw contains byte > 242");
    }
    return out;
}

inline WaveBundle deserialize_wave(const std::vector<uint8_t>& buf) {
    if (buf.size() < 9) {
        throw std::runtime_error("invalid .titw: too short");
    }
    if (count_bad_base3_bytes(buf) != 0) {
        throw std::runtime_error("invalid .titw: contains byte > 242 (Pure Base-3 violation)");
    }
    if (buf[0] != 'T' || buf[1] != 'I' || buf[2] != 'T' || buf[3] != 'W' || buf[4] != '2') {
        throw std::runtime_error("invalid .titw: bad magic (expected TITW2)");
    }
    WaveBundle bundle;
    bundle.phase_mask = buf[5];
    bool has_2t_ext = (buf[7] == 1);
    if (buf[7] > 1) {
        throw std::runtime_error("invalid .titw: unsupported header flag");
    }
    size_t n_shelves = static_cast<size_t>(buf[6]) + (has_2t_ext ? static_cast<size_t>(buf[8]) * 243ULL : 0ULL);
    size_t pos = 9;

    bundle.shelves.reserve(n_shelves);
    for (size_t si = 0; si < n_shelves; ++si) {
        size_t hdr_need = has_2t_ext ? 11 : 10;
        if (pos + hdr_need > buf.size()) {
            throw std::runtime_error("invalid .titw: truncated shelf header");
        }
        ShelfWave sh;
        if (has_2t_ext) {
            sh.tower_id = buf[pos++];
            if (sh.tower_id > MAX_TOWER_ID) {
                throw std::runtime_error("invalid .titw: tower_id > 80");
            }
        }
        sh.shelf_f = buf[pos++];
        int32_t counts[3];
        for (int ph = 0; ph < 3; ++ph) {
            counts[ph] = decode_word_bytes(buf[pos], buf[pos + 1], buf[pos + 2]);
            pos += 3;
            if (counts[ph] < 0) {
                throw std::runtime_error("invalid .titw: negative instruction count");
            }
        }
        for (int ph = 0; ph < 3; ++ph) {
            size_t need = static_cast<size_t>(counts[ph]) * INST_BYTES;
            if (pos + need > buf.size()) {
                throw std::runtime_error("invalid .titw: truncated phase rail");
            }
            sh.rails[static_cast<size_t>(ph)].resize(static_cast<size_t>(counts[ph]));
            for (int32_t i = 0; i < counts[ph]; ++i) {
                sh.rails[static_cast<size_t>(ph)][static_cast<size_t>(i)] = Inst{
                    buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4], buf[pos + 5]
                };
                pos += INST_BYTES;
            }
        }
        bundle.shelves.push_back(std::move(sh));
    }
    if (pos != buf.size()) {
        throw std::runtime_error("invalid .titw: trailing bytes");
    }
    return bundle;
}

// Strip 0° Guard and 120° Core physically -> B7 Zero-Leak Wave (p0=0 B, p1=0 B)
inline WaveBundle strip_to_b7(const WaveBundle& src) {
    WaveBundle b7;
    b7.phase_mask = MASK_P2_PUBLIC;
    b7.shelves.reserve(src.shelves.size());
    for (const auto& s : src.shelves) {
        ShelfWave dst;
        dst.shelf_f = s.shelf_f;
        dst.tower_id = s.tower_id;
        dst.rails[2] = s.rails[2];  // ONLY 240° Public survives
        b7.shelves.push_back(std::move(dst));
    }
    return b7;
}

struct WaveCompileResult {
    WaveBundle bundle;
    std::vector<uint8_t> bytes;
    size_t bad_bytes = 0;
};

// Compile Multi-Shelf 3-Phase .tit source directly into physically separated 3-Phase Rails (.titw)
inline WaveCompileResult compile_wave_source(const std::string& source, const CompileOptions& opts = {}) {
    struct RawLine {
        int line_no;
        std::vector<std::string> toks;
    };
    struct RailBuild {
        std::vector<RawLine> lines;
        std::unordered_map<std::string, int32_t> labels;
    };
    struct ShelfBuild {
        uint8_t shelf_f = 0;
        uint8_t tower_id = 0;
        std::array<RailBuild, 3> rails;
    };

    std::vector<ShelfBuild> builds;
    std::unordered_map<uint16_t, size_t> shelf_idx_map;

    auto ensure_shelf = [&](uint8_t tower_id, uint8_t f) -> size_t {
        uint16_t key = static_cast<uint16_t>((static_cast<uint16_t>(tower_id) << 8) | f);
        auto it = shelf_idx_map.find(key);
        if (it != shelf_idx_map.end()) return it->second;
        size_t idx = builds.size();
        ShelfBuild sb;
        sb.shelf_f = f;
        sb.tower_id = tower_id;
        builds.push_back(std::move(sb));
        shelf_idx_map[key] = idx;
        return idx;
    };

    size_t cur_shelf_idx = 0;
    bool has_shelf = false;
    uint8_t cur_phase = 0;

    std::istringstream iss(source);
    std::string line;
    int line_no = 0;

    // Pass 1: partition source lines into (tower_id, shelf_f, phase 0/1/2) rails & per-rail labels
    while (std::getline(iss, line)) {
        ++line_no;
        auto toks = tokenize_line(line);
        if (toks.empty()) continue;

        std::string head = to_lower_ascii(toks[0]);
        if (head == "shelf") {
            if (toks.size() != 2) {
                throw std::runtime_error("line " + std::to_string(line_no) + ": shelf expects 1 argument");
            }
            uint8_t tid = 0, f = 0;
            parse_shelf_addr(toks[1], line_no, tid, f);
            cur_shelf_idx = ensure_shelf(tid, f);
            has_shelf = true;
            cur_phase = 0;
            continue;
        }
        if (head == "phase") {
            if (toks.size() != 2) {
                throw std::runtime_error("line " + std::to_string(line_no) + ": phase expects 1 argument");
            }
            if (!has_shelf) {
                cur_shelf_idx = ensure_shelf(0, 0);
                has_shelf = true;
            }
            uint8_t next_ph = parse_phase_val(toks[1], line_no);
            if (opts.enforce_static_phase && next_ph < cur_phase) {
                throw std::runtime_error(
                    "line " + std::to_string(line_no) +
                    ": COMPILE_PHASE_ESCALATION_ERROR (cannot escalate from phase " +
                    std::to_string(cur_phase) + " to " + std::to_string(next_ph) + ")");
            }
            cur_phase = next_ph;
            continue;
        }

        if (!has_shelf) {
            cur_shelf_idx = ensure_shelf(0, 0);
            has_shelf = true;
        }

        auto& rail = builds[cur_shelf_idx].rails[cur_phase];
        while (!toks.empty() && toks[0].back() == ':') {
            std::string lbl = toks[0].substr(0, toks[0].size() - 1);
            if (lbl.empty()) throw std::runtime_error("line " + std::to_string(line_no) + ": empty label");
            if (rail.labels.count(lbl)) {
                throw std::runtime_error("line " + std::to_string(line_no) + ": duplicate label '" + lbl + "'");
            }
            rail.labels[lbl] = static_cast<int32_t>(rail.lines.size());
            toks.erase(toks.begin());
        }
        if (toks.empty()) continue;
        rail.lines.push_back(RawLine{line_no, std::move(toks)});
    }

    // Pass 2: assemble each rail independently (cross-phase jumps are structurally impossible!)
    WaveBundle bundle;
    bundle.phase_mask = MASK_ALL_3P;

    for (const auto& sb : builds) {
        ShelfWave sw;
        sw.shelf_f = sb.shelf_f;
        sw.tower_id = sb.tower_id;

        for (uint8_t ph = 0; ph < 3; ++ph) {
            const auto& rb = sb.rails[ph];
            auto resolve_rel = [&](const std::string& lbl, int32_t cur_pc, int ln) -> uint8_t {
                auto it = rb.labels.find(lbl);
                if (it == rb.labels.end()) {
                    throw std::runtime_error(
                        "line " + std::to_string(ln) + ": unknown label '" + lbl +
                        "' in shelf " + std::to_string(sb.tower_id) + ":" + std::to_string(sb.shelf_f) +
                        " phase=" + std::to_string(ph) + " (cross-phase jumps are forbidden)");
                }
                int32_t delta = it->second - cur_pc;
                if (delta < -TRYTE_OFFSET || delta > TRYTE_OFFSET) {
                    throw std::runtime_error("line " + std::to_string(ln) + ": branch out of tryte range");
                }
                return encode_tryte(delta);
            };

            sw.rails[ph].reserve(rb.lines.size());
            for (int32_t i = 0; i < static_cast<int32_t>(rb.lines.size()); ++i) {
                const auto& row = rb.lines[static_cast<size_t>(i)];
                const auto& t = row.toks;
                std::string op = to_lower_ascii(t[0]);
                Inst ins{};
                if (!assemble_common_inst(t, row.line_no, i, ph, opts, resolve_rel, ins)) {
                    throw std::runtime_error("line " + std::to_string(row.line_no) + ": unknown instruction '" + op + "'");
                }
                sw.rails[ph].push_back(ins);
            }
        }
        bundle.shelves.push_back(std::move(sw));
    }

    WaveCompileResult res;
    res.bundle = std::move(bundle);
    res.bytes = serialize_wave(res.bundle);
    res.bad_bytes = count_bad_base3_bytes(res.bytes);
    return res;
}

// Execute a single Lazy-Woken Frequency Shelf across its physically separated 3-Phase Rails
inline RunResult run_wave_shelf_ptr(
    TritVM& vm,
    const WaveBundle& bundle,
    const ShelfWave* sh,
    uint8_t allowed_mask,
    uint64_t max_steps,
    bool trace,
    bool reset_mem) {
    RunResult res{};
    if (sh == nullptr) {
        res.halted_cleanly = false;
        res.trap = Trap::INVALID_REG_OR_ADDR;
        res.status_trit = -1;
        return res;
    }

    if (reset_mem) {
        vm.reset();
    } else {
        vm.regs.fill(0);
        vm.pc = 0;
        vm.status = 1;
        vm.port_missing = false;
        vm.public_outputs.clear();
        vm.call_stack.clear();
    }
    vm.shelf = sh->shelf_f;
    vm.tower_id = sh->tower_id;
    uint8_t eff_mask = static_cast<uint8_t>(allowed_mask & bundle.phase_mask);

    for (uint8_t ph = 0; ph < 3; ++ph) {
        if ((eff_mask & (1u << ph)) == 0) continue;
        const auto& rail = sh->rails[ph];
        if (rail.empty()) continue;

        // Hardware boundary: wipe scratch registers t0..t8 & bounded call stack per phase rail!
        vm.regs.fill(0);
        vm.call_stack.clear();
        vm.phase = ph;
        vm.pc = 0;

        const int32_t code_len = static_cast<int32_t>(rail.size());
        auto fail_trap = [&](Trap t) -> RunResult {
            vm.status = -1;
            res.halted_cleanly = false;
            res.trap = t;
            res.status_trit = -1;
            res.final_phase = vm.phase;
            res.final_shelf = vm.shelf;
            res.final_tower = vm.tower_id;
            res.t0 = vm.regs[0];
            vm.public_outputs.clear();
            res.public_outputs.clear();
            return res;
        };

        while (vm.pc < code_len && res.steps < max_steps) {
            if (vm.pc < 0) return fail_trap(Trap::PC_OUT_OF_BOUNDS);
            const Inst& ins = rail[static_cast<size_t>(vm.pc)];
            if (ins.op > TRYTE_MAX_BYTE || ins.a > TRYTE_MAX_BYTE || ins.b > TRYTE_MAX_BYTE ||
                ins.c > TRYTE_MAX_BYTE || ins.d > TRYTE_MAX_BYTE || ins.e > TRYTE_MAX_BYTE) {
                return fail_trap(Trap::BAD_BASE3_BYTE);
            }
            if (trace) {
                std::cerr << "[tw=" << static_cast<int>(sh->tower_id)
                          << " f=" << static_cast<int>(sh->shelf_f) << " ph=" << static_cast<int>(ph)
                          << " pc=" << vm.pc << "] op=" << static_cast<int>(ins.op) << "\n";
            }
            ++res.steps;
            int32_t next_pc = vm.pc + 1;
            bool rail_done = false;
            Trap tr = vm.exec_step(ins, vm.pc, code_len, next_pc, rail_done, false);
            if (tr != Trap::NONE) return fail_trap(tr);
            if (rail_done) break;
            vm.pc = next_pc;
        }
        if (res.steps >= max_steps) {
            return fail_trap(Trap::STEP_LIMIT_EXCEEDED);
        }
        // Fail-Closed Wave Guard (A1/A7): if 0° Guard or 120° Core ended in VETO (status < 0),
        // stop the entire shelf immediately and never execute subsequent phases or emit 240° outputs.
        if (vm.status < 0) {
            return fail_trap(Trap::AIRLOCK_VIOLATION);
        }
    }

    res.halted_cleanly = true;
    res.trap = Trap::NONE;
    res.status_trit = vm.status;
    res.final_phase = vm.phase;
    res.final_shelf = vm.shelf;
    res.final_tower = vm.tower_id;
    res.t0 = vm.regs[0];
    res.public_outputs = vm.public_outputs;
    return res;
}

inline RunResult run_wave_shelf(
    TritVM& vm,
    const WaveBundle& bundle,
    uint8_t shelf_f,
    uint8_t allowed_mask = MASK_ALL_3P,
    uint64_t max_steps = 1000000,
    bool trace = false,
    bool reset_mem = true) {
    return run_wave_shelf_ptr(vm, bundle, bundle.find_shelf(shelf_f), allowed_mask, max_steps, trace, reset_mem);
}

inline RunResult run_wave_shelf_2t(
    TritVM& vm,
    const WaveBundle& bundle,
    uint8_t tower_id,
    uint8_t shelf_f,
    uint8_t allowed_mask = MASK_ALL_3P,
    uint64_t max_steps = 1000000,
    bool trace = false,
    bool reset_mem = true) {
    return run_wave_shelf_ptr(vm, bundle, bundle.find_shelf(tower_id, shelf_f), allowed_mask, max_steps, trace, reset_mem);
}

}  // namespace tit
