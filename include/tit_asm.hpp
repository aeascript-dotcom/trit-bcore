#pragma once

#include "tit_core.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <vector>

namespace tit {

struct CompileOptions {
    bool enforce_static_phase = true;  // Compile-time 3-Phase Zero-Leak check
};

struct CompileResult {
    Program program;
    std::vector<uint8_t> bytes;
    size_t bad_bytes = 0;
};

inline std::string to_lower_ascii(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

inline std::vector<std::string> tokenize_line(const std::string& raw) {
    // Strip ';' or '#' comments
    std::string line = raw;
    for (size_t i = 0; i < line.size(); ++i) {
        if (line[i] == ';' || line[i] == '#') {
            line = line.substr(0, i);
            break;
        }
    }
    // Replace commas with spaces
    for (char& c : line) {
        if (c == ',') c = ' ';
    }
    std::istringstream iss(line);
    std::vector<std::string> toks;
    std::string tok;
    while (iss >> tok) toks.push_back(tok);
    return toks;
}

inline uint8_t parse_reg(const std::string& tok, int line_no) {
    std::string s = to_lower_ascii(tok);
    if (s.size() == 2 && s[0] == 't' && s[1] >= '0' && s[1] <= '8') {
        return static_cast<uint8_t>(s[1] - '0');
    }
    throw std::runtime_error("line " + std::to_string(line_no) + ": expected register t0..t8, got '" + tok + "'");
}

inline int32_t parse_imm(const std::string& tok, int line_no) {
    std::string low = to_lower_ascii(tok);
    if (low == "veto" || low == "-") return -1;
    if (low == "hold") return 0;
    if (low == "allow" || low == "+") return 1;
    if (tok.size() >= 3 && (tok[0] == 't' || tok[0] == 'T') && tok[1] == '(' && tok.back() == ')') {
        return parse_trit_literal(tok);
    }
    if (tok.size() >= 3 && (tok[0] == 'f' || tok[0] == 'F') && tok[1] == '(' && tok.back() == ')') {
        return parse_fixed_literal(tok);
    }
    try {
        size_t idx = 0;
        long long v = std::stoll(tok, &idx, 10);
        if (idx != tok.size()) {
            throw std::invalid_argument("trailing chars");
        }
        if (v < WORD_MIN || v > WORD_MAX) {
            throw std::out_of_range("immediate outside 15-trit balanced range [-7174453, +7174453]");
        }
        return static_cast<int32_t>(v);
    } catch (const std::exception& e) {
        throw std::runtime_error("line " + std::to_string(line_no) + ": invalid immediate '" + tok + "': " + e.what());
    }
}

inline uint8_t parse_bank(const std::string& tok, int line_no) {
    std::string s = to_lower_ascii(tok);
    if (s == "0" || s == "m0" || s == "guard") return 0;
    if (s == "1" || s == "m1" || s == "core") return 1;
    if (s == "2" || s == "m2" || s == "public" || s == "b7") return 2;
    throw std::runtime_error("line " + std::to_string(line_no) + ": invalid bank '" + tok + "' (expected m0/m1/m2 or 0/1/2)");
}

inline uint8_t parse_phase_val(const std::string& tok, int line_no) {
    std::string s = to_lower_ascii(tok);
    if (s == "0" || s == "0deg" || s == "guard") return 0;
    if (s == "1" || s == "120" || s == "120deg" || s == "core") return 1;
    if (s == "2" || s == "240" || s == "240deg" || s == "public" || s == "b7") return 2;
    throw std::runtime_error("line " + std::to_string(line_no) + ": invalid phase '" + tok + "' (expected 0/1/2 or guard/core/public)");
}

inline uint8_t parse_u242(const std::string& tok, int line_no, const char* what) {
    int32_t v = parse_imm(tok, line_no);
    if (v < 0 || v > TRYTE_MAX_BYTE) {
        throw std::runtime_error("line " + std::to_string(line_no) + ": " + what + " must be in 0..242, got " + tok);
    }
    return static_cast<uint8_t>(v);
}

// Parse "shelf_f" (tower_id=0) or "tower_id:shelf_f" (tower_id in 0..80, shelf_f in 0..242)
inline void parse_shelf_addr(const std::string& tok, int line_no, uint8_t& out_tower, uint8_t& out_shelf) {
    auto colon = tok.find(':');
    if (colon == std::string::npos) {
        out_tower = 0;
        out_shelf = parse_u242(tok, line_no, "shelf");
        return;
    }
    if (tok.find(':', colon + 1) != std::string::npos || colon == 0 || colon + 1 >= tok.size()) {
        throw std::runtime_error("line " + std::to_string(line_no) + ": invalid 2-tryte shelf '" + tok + "' (expected tower:shelf)");
    }
    int32_t tid = parse_imm(tok.substr(0, colon), line_no);
    if (tid < 0 || tid > MAX_TOWER_ID) {
        throw std::runtime_error("line " + std::to_string(line_no) + ": tower_id must be in 0..80, got " + tok.substr(0, colon));
    }
    out_tower = static_cast<uint8_t>(tid);
    out_shelf = parse_u242(tok.substr(colon + 1), line_no, "shelf_f");
}

// Shared assembler for common instructions across flat (.titb) and 3-phase wave (.titw) rails
template <typename ResolveRelFn>
inline bool assemble_common_inst(
    const std::vector<std::string>& t,
    int line_no,
    int32_t cur_pc,
    uint8_t cur_phase,
    const CompileOptions& opts,
    ResolveRelFn&& resolve_rel,
    Inst& ins) {
    const std::string op = to_lower_ascii(t[0]);
    auto expect_args = [&](size_t n) {
        if (t.size() != n + 1) {
            throw std::runtime_error("line " + std::to_string(line_no) + ": '" + op + "' expects " + std::to_string(n) + " operand(s)");
        }
    };

    if (op == "halt") {
        expect_args(0);
        ins.op = static_cast<uint8_t>(Op::HALT);
    } else if (op == "ret") {
        expect_args(0);
        ins.op = static_cast<uint8_t>(Op::RET);
    } else if (op == "ldi") {
        expect_args(2);
        ins.op = static_cast<uint8_t>(Op::LDI);
        ins.a = parse_reg(t[1], line_no);
        auto wb = encode_word_bytes(parse_imm(t[2], line_no));
        ins.b = wb[0];
        ins.c = wb[1];
        ins.d = wb[2];
    } else if (op == "mov") {
        expect_args(2);
        ins.op = static_cast<uint8_t>(Op::MOV);
        ins.a = parse_reg(t[1], line_no);
        ins.b = parse_reg(t[2], line_no);
    } else if (op == "tadd" || op == "tsub" || op == "tmul" || op == "tmin" ||
               op == "tmax" || op == "tcmp" || op == "tfmul" || op == "tfdiv" || op == "tclamp") {
        expect_args(3);
        if (op == "tadd") ins.op = static_cast<uint8_t>(Op::TADD);
        else if (op == "tsub") ins.op = static_cast<uint8_t>(Op::TSUB);
        else if (op == "tmul") ins.op = static_cast<uint8_t>(Op::TMUL);
        else if (op == "tmin") ins.op = static_cast<uint8_t>(Op::TMIN);
        else if (op == "tmax") ins.op = static_cast<uint8_t>(Op::TMAX);
        else if (op == "tcmp") ins.op = static_cast<uint8_t>(Op::TCMP);
        else if (op == "tfmul") ins.op = static_cast<uint8_t>(Op::TFMUL);
        else if (op == "tfdiv") ins.op = static_cast<uint8_t>(Op::TFDIV);
        else ins.op = static_cast<uint8_t>(Op::TCLAMP);
        ins.a = parse_reg(t[1], line_no);
        ins.b = parse_reg(t[2], line_no);
        ins.c = parse_reg(t[3], line_no);
    } else if (op == "tnot" || op == "tsign" || op == "tabs") {
        expect_args(2);
        if (op == "tnot") ins.op = static_cast<uint8_t>(Op::TNOT);
        else if (op == "tsign") ins.op = static_cast<uint8_t>(Op::TSIGN);
        else ins.op = static_cast<uint8_t>(Op::TABS);
        ins.a = parse_reg(t[1], line_no);
        ins.b = parse_reg(t[2], line_no);
    } else if (op == "trot") {
        expect_args(3);
        ins.op = static_cast<uint8_t>(Op::TROT);
        ins.a = parse_reg(t[1], line_no);
        ins.b = parse_reg(t[2], line_no);
        int32_t dir = parse_imm(t[3], line_no);
        if (dir < -1 || dir > 1) {
            throw std::runtime_error("line " + std::to_string(line_no) + ": trot dir must be -1, 0, or +1");
        }
        ins.c = encode_tryte(dir);
    } else if (op == "br3") {
        expect_args(4);
        ins.op = static_cast<uint8_t>(Op::BR3);
        ins.a = parse_reg(t[1], line_no);
        ins.b = resolve_rel(t[2], cur_pc, line_no);
        ins.c = resolve_rel(t[3], cur_pc, line_no);
        ins.d = resolve_rel(t[4], cur_pc, line_no);
    } else if (op == "jmp") {
        expect_args(1);
        ins.op = static_cast<uint8_t>(Op::JMP);
        ins.a = resolve_rel(t[1], cur_pc, line_no);
    } else if (op == "call") {
        expect_args(1);
        ins.op = static_cast<uint8_t>(Op::CALL);
        ins.a = resolve_rel(t[1], cur_pc, line_no);
    } else if (op == "load") {
        expect_args(3);
        uint8_t bank = parse_bank(t[2], line_no);
        if (opts.enforce_static_phase && bank < cur_phase) {
            throw std::runtime_error(
                "line " + std::to_string(line_no) +
                ": COMPILE_PHASE_ZERO_LEAK_ERROR (phase " + std::to_string(cur_phase) +
                " cannot LOAD from protected bank M" + std::to_string(bank) + ")");
        }
        ins.op = static_cast<uint8_t>(Op::LOAD);
        ins.a = parse_reg(t[1], line_no);
        ins.b = bank;
        ins.c = parse_u242(t[3], line_no, "addr");
    } else if (op == "store") {
        expect_args(3);
        uint8_t bank = parse_bank(t[1], line_no);
        if (opts.enforce_static_phase && bank < cur_phase) {
            throw std::runtime_error(
                "line " + std::to_string(line_no) +
                ": COMPILE_PHASE_ZERO_LEAK_ERROR (phase " + std::to_string(cur_phase) +
                " cannot STORE into protected bank M" + std::to_string(bank) + ")");
        }
        ins.op = static_cast<uint8_t>(Op::STORE);
        ins.a = bank;
        ins.b = parse_u242(t[2], line_no, "addr");
        ins.c = parse_reg(t[3], line_no);
    } else if (op == "airlock_in") {
        expect_args(2);
        if (opts.enforce_static_phase && cur_phase != 0) {
            throw std::runtime_error(
                "line " + std::to_string(line_no) +
                ": COMPILE_AIRLOCK_ERROR (airlock_in must run in phase 0 / Guard)");
        }
        ins.op = static_cast<uint8_t>(Op::AIRLOCK_IN);
        ins.a = parse_reg(t[1], line_no);
        ins.b = parse_u242(t[2], line_no, "port");
    } else if (op == "airlock_out") {
        expect_args(1);
        if (opts.enforce_static_phase && cur_phase != 2) {
            throw std::runtime_error(
                "line " + std::to_string(line_no) +
                ": COMPILE_AIRLOCK_ERROR (airlock_out must run in phase 2 / 240deg Public)");
        }
        ins.op = static_cast<uint8_t>(Op::AIRLOCK_OUT);
        ins.a = parse_reg(t[1], line_no);
    } else if (op == "onion_step" || op == "molt_guard") {
        expect_args(3);
        if (op == "molt_guard" && opts.enforce_static_phase && cur_phase == 2) {
            throw std::runtime_error(
                "line " + std::to_string(line_no) +
                ": COMPILE_PHASE_ZERO_LEAK_ERROR (molt_guard forbidden in phase 2 / 240deg Public)");
        }
        ins.op = static_cast<uint8_t>(op == "onion_step" ? Op::ONION_STEP : Op::MOLT_GUARD);
        ins.a = parse_reg(t[1], line_no);
        ins.b = parse_reg(t[2], line_no);
        ins.c = parse_u242(t[3], line_no, "slot");
    } else if (op == "drift_watch" || op == "whatif_fork" ||
               op == "tadd30" || op == "tsub30" || op == "tmul30") {
        expect_args(3);
        if (op == "drift_watch") ins.op = static_cast<uint8_t>(Op::DRIFT_WATCH);
        else if (op == "whatif_fork") ins.op = static_cast<uint8_t>(Op::WHATIF_FORK);
        else if (op == "tadd30") ins.op = static_cast<uint8_t>(Op::TADD30);
        else if (op == "tsub30") ins.op = static_cast<uint8_t>(Op::TSUB30);
        else ins.op = static_cast<uint8_t>(Op::TMUL30);
        ins.a = parse_reg(t[1], line_no);
        ins.b = parse_reg(t[2], line_no);
        ins.c = parse_reg(t[3], line_no);
    } else if (op == "cause_link") {
        expect_args(3);
        ins.op = static_cast<uint8_t>(Op::CAUSE_LINK);
        ins.a = parse_reg(t[1], line_no);
        ins.b = parse_u242(t[2], line_no, "src_shelf");
        ins.c = parse_u242(t[3], line_no, "dst_shelf");
    } else if (op == "cause_ripple") {
        expect_args(3);
        ins.op = static_cast<uint8_t>(Op::CAUSE_RIPPLE);
        ins.a = parse_reg(t[1], line_no);
        ins.b = parse_u242(t[2], line_no, "root_shelf");
        ins.c = parse_reg(t[3], line_no);
    } else if (op == "contract_chk") {
        expect_args(1);
        ins.op = static_cast<uint8_t>(Op::CONTRACT_CHK);
        ins.a = parse_reg(t[1], line_no);
    } else if (op == "sovereign_gate") {
        expect_args(2);
        ins.op = static_cast<uint8_t>(Op::SOVEREIGN_GATE);
        ins.a = parse_reg(t[1], line_no);
        ins.b = parse_reg(t[2], line_no);
    } else {
        return false;
    }
    return true;
}

inline CompileResult compile_source(const std::string& source, const CompileOptions& opts = {}) {
    struct RawLine {
        int line_no;
        std::vector<std::string> toks;
    };

    std::vector<RawLine> parsed;
    std::unordered_map<std::string, int32_t> labels;
    std::unordered_map<std::string, uint8_t> label_phases;
    std::istringstream iss(source);
    std::string line;
    int line_no = 0;
    int32_t pc = 0;
    uint8_t pass1_phase = 0;

    // Pass 1: collect labels (with their phase) & instruction lines
    while (std::getline(iss, line)) {
        ++line_no;
        auto toks = tokenize_line(line);
        if (toks.empty()) continue;
        while (!toks.empty() && toks[0].back() == ':') {
            std::string lbl = toks[0].substr(0, toks[0].size() - 1);
            if (lbl.empty()) {
                throw std::runtime_error("line " + std::to_string(line_no) + ": empty label");
            }
            if (labels.count(lbl)) {
                throw std::runtime_error("line " + std::to_string(line_no) + ": duplicate label '" + lbl + "'");
            }
            labels[lbl] = pc;
            label_phases[lbl] = pass1_phase;
            toks.erase(toks.begin());
        }
        if (toks.empty()) continue;
        if (to_lower_ascii(toks[0]) == "phase" && toks.size() == 2) {
            try {
                pass1_phase = parse_phase_val(toks[1], line_no);
            } catch (...) {
                // Pass 2 will report exact syntax error
            }
        }
        parsed.push_back(RawLine{line_no, std::move(toks)});
        ++pc;
    }

    auto resolve_rel = [&](const std::string& lbl, int32_t cur_pc, int ln) -> uint8_t {
        auto it = labels.find(lbl);
        if (it == labels.end()) {
            throw std::runtime_error("line " + std::to_string(ln) + ": unknown label '" + lbl + "'");
        }
        int32_t delta = it->second - cur_pc;
        if (delta < -TRYTE_OFFSET || delta > TRYTE_OFFSET) {
            throw std::runtime_error("line " + std::to_string(ln) + ": branch target '" + lbl + "' out of [-121, +121] tryte range");
        }
        return encode_tryte(delta);
    };

    Program prog;
    prog.code.reserve(parsed.size());
    uint8_t static_phase = 0;

    // Pass 2: assemble + optional compile-time 3-Phase Zero-Leak verification
    for (int32_t i = 0; i < static_cast<int32_t>(parsed.size()); ++i) {
        const auto& row = parsed[static_cast<size_t>(i)];
        const auto& t = row.toks;
        std::string op = to_lower_ascii(t[0]);
        Inst ins{};

        auto expect_args = [&](size_t n) {
            if (t.size() != n + 1) {
                throw std::runtime_error("line " + std::to_string(row.line_no) + ": '" + op + "' expects " + std::to_string(n) + " operand(s)");
            }
        };

        if (op == "shelf") {
            expect_args(1);
            uint8_t tid = 0, sf = 0;
            parse_shelf_addr(t[1], row.line_no, tid, sf);
            ins.op = static_cast<uint8_t>(Op::SHELF);
            ins.a = sf;
            ins.b = tid;
            if (i == 0) {
                prog.default_shelf = sf;
                prog.default_tower = tid;
            }
        } else if (op == "phase") {
            expect_args(1);
            uint8_t next_ph = parse_phase_val(t[1], row.line_no);
            if (opts.enforce_static_phase && next_ph < static_phase) {
                throw std::runtime_error(
                    "line " + std::to_string(row.line_no) +
                    ": COMPILE_PHASE_ESCALATION_ERROR (cannot escalate from phase " +
                    std::to_string(static_phase) + " to " + std::to_string(next_ph) + ")");
            }
            static_phase = next_ph;
            ins.op = static_cast<uint8_t>(Op::PHASE);
            ins.a = next_ph;
        } else {
            if (op == "call" && t.size() == 2 && opts.enforce_static_phase) {
                auto lp = label_phases.find(t[1]);
                if (lp != label_phases.end() && lp->second != static_phase) {
                    throw std::runtime_error(
                        "line " + std::to_string(row.line_no) +
                        ": COMPILE_CALL_CROSS_PHASE_ERROR (phase " + std::to_string(static_phase) +
                        " cannot CALL label '" + t[1] + "' in phase " + std::to_string(lp->second) + ")");
                }
            }
            if (!assemble_common_inst(t, row.line_no, i, static_phase, opts, resolve_rel, ins)) {
                throw std::runtime_error("line " + std::to_string(row.line_no) + ": unknown instruction '" + op + "'");
            }
        }

        prog.code.push_back(ins);
    }

    CompileResult res;
    res.program = std::move(prog);
    res.bytes = serialize_program(res.program);
    res.bad_bytes = count_bad_base3_bytes(res.bytes);
    return res;
}

}  // namespace tit
