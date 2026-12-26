#pragma once

#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace tit {

constexpr int32_t TRYTE_OFFSET = 121;      // -121 .. +121 -> 0 .. 242
constexpr uint8_t TRYTE_MAX_BYTE = 242;    // Pure Base-3 ceiling (3^5 - 1)
constexpr int32_t WORD_MAX = 7174453;      // (3^15 - 1) / 2
constexpr int32_t WORD_MIN = -7174453;     // -(3^15 - 1) / 2
constexpr int64_t WORD_RADIX = 14348907LL; // 3^15 (exact balanced 2-word radix)
constexpr int64_t WORD30_MAX = 102945566047324LL;   // (3^30 - 1) / 2 (exact)
constexpr int64_t WORD30_MIN = -102945566047324LL;  // -(3^30 - 1) / 2 (exact)
constexpr int NUM_TRITS_WORD = 15;
constexpr int NUM_REGS = 9;                // t0..t8 (3^2)
constexpr int BANK_SIZE = 243;             // 3^5 slots per phase bank
constexpr int INST_BYTES = 6;              // 6 trytes per instruction
constexpr int HEADER_BYTES = 9;            // "TIT01" (5) + shelf (1) + len (3)
constexpr int MAX_CALL_DEPTH = 27;         // 3^3 bounded intra-phase call stack
constexpr int MAX_CAUSAL_DEPTH = 27;       // 3^3 bounded DAG ripple depth
constexpr int32_t FIXED_SCALE = 10000;     // Decision #1: Decimal-Exact scale=10000
constexpr uint8_t MAX_TOWER_ID = 80;       // 2-tryte shelf: tower_id 0..80 (81 * 243 = 19,683)

// TiT v2.0 Multi-Angle / 4-Gear Capability Mask
constexpr uint8_t GEAR_4D     = 1;   // Gear 1: Onion Time + Zero-Skip + Auto-Molt
constexpr uint8_t GEAR_6D     = 2;   // Gear 2: Drift Watch (ΔY velocity)
constexpr uint8_t GEAR_9D     = 4;   // Gear 3: Causal DAG + Ripple + Shadow What-If
constexpr uint8_t GEAR_TIT_3P = 8;   // Gear 4: 3-Phase Hardware Isolation (v1.0 default)
constexpr uint8_t GEAR_ALL    = 15;  // All 4 gears enabled

enum class Op : uint8_t {
    HALT        = 0,
    LDI         = 1,
    MOV         = 2,
    TADD        = 3,
    TSUB        = 4,
    TMUL        = 5,
    TNOT        = 6,
    TMIN        = 7,
    TMAX        = 8,
    TCMP        = 9,
    TSIGN       = 10,
    TROT        = 11,
    BR3         = 12,
    JMP         = 13,
    SHELF       = 14,
    PHASE       = 15,
    LOAD        = 16,
    STORE       = 17,
    AIRLOCK_IN  = 18,
    AIRLOCK_OUT = 19,
    CALL        = 20,
    RET         = 21,
    TFMUL       = 22,
    TFDIV       = 23,
    TABS        = 24,
    TCLAMP      = 25,
    // TiT v2.0 Multi-Angle / 4-Gear Append-Only Opcodes (26..36)
    ONION_STEP     = 26,
    MOLT_GUARD     = 27,
    DRIFT_WATCH    = 28,
    CAUSE_LINK     = 29,
    CAUSE_RIPPLE   = 30,
    WHATIF_FORK    = 31,
    CONTRACT_CHK   = 32,
    SOVEREIGN_GATE = 33,
    TADD30         = 34,
    TSUB30         = 35,
    TMUL30         = 36,
};

enum class Trap : int8_t {
    NONE                     = 0,
    PHASE_VIOLATION          = 1,
    PRIVILEGE_ESCALATION     = 2,
    AIRLOCK_VIOLATION        = 3,
    INVALID_OPCODE           = 4,
    INVALID_REG_OR_ADDR      = 5,
    PC_OUT_OF_BOUNDS         = 6,
    STEP_LIMIT_EXCEEDED      = 7,
    BAD_BASE3_BYTE           = 8,
    STACK_OVERFLOW           = 9,
    STACK_UNDERFLOW          = 10,
    DIV_BY_ZERO              = 11,
    // TiT v2.0 Multi-Angle Traps (12..16)
    CAUSAL_CYCLE             = 12,
    SOVEREIGNTY_VETO         = 13,
    CONTRACT_VIOLATION       = 14,
    WHATIF_MUTATION          = 15,
    UNENGAGED_GEAR           = 16,
};

inline const char* trap_name(Trap t) {
    switch (t) {
        case Trap::NONE:                 return "NONE";
        case Trap::PHASE_VIOLATION:      return "TRAP_PHASE_VIOLATION";
        case Trap::PRIVILEGE_ESCALATION: return "TRAP_PRIVILEGE_ESCALATION";
        case Trap::AIRLOCK_VIOLATION:    return "TRAP_AIRLOCK_VIOLATION";
        case Trap::INVALID_OPCODE:       return "TRAP_INVALID_OPCODE";
        case Trap::INVALID_REG_OR_ADDR:  return "TRAP_INVALID_REG_OR_ADDR";
        case Trap::PC_OUT_OF_BOUNDS:     return "TRAP_PC_OUT_OF_BOUNDS";
        case Trap::STEP_LIMIT_EXCEEDED:  return "TRAP_STEP_LIMIT_EXCEEDED";
        case Trap::BAD_BASE3_BYTE:       return "TRAP_BAD_BASE3_BYTE";
        case Trap::STACK_OVERFLOW:       return "TRAP_STACK_OVERFLOW";
        case Trap::STACK_UNDERFLOW:      return "TRAP_STACK_UNDERFLOW";
        case Trap::DIV_BY_ZERO:          return "TRAP_DIV_BY_ZERO";
        case Trap::CAUSAL_CYCLE:         return "TRAP_CAUSAL_CYCLE";
        case Trap::SOVEREIGNTY_VETO:     return "TRAP_SOVEREIGNTY_VETO";
        case Trap::CONTRACT_VIOLATION:   return "TRAP_CONTRACT_VIOLATION";
        case Trap::WHATIF_MUTATION:      return "TRAP_WHATIF_MUTATION";
        case Trap::UNENGAGED_GEAR:       return "TRAP_UNENGAGED_GEAR";
    }
    return "TRAP_UNKNOWN";
}

inline int8_t sign_trit(int32_t v) {
    if (v > 0) return 1;
    if (v < 0) return -1;
    return 0;
}

inline int32_t clamp_word(int64_t v) {
    if (v > WORD_MAX) return WORD_MAX;
    if (v < WORD_MIN) return WORD_MIN;
    return static_cast<int32_t>(v);
}

inline int64_t clamp_word30(int64_t v) {
    if (v > WORD30_MAX) return WORD30_MAX;
    if (v < WORD30_MIN) return WORD30_MIN;
    return v;
}

inline void pack_word30_pair(int64_t v, int32_t& lo, int32_t& hi) {
    int64_t c = clamp_word30(v);
    int64_t q = c / WORD_RADIX;
    int64_t r = c % WORD_RADIX;
    if (r > WORD_MAX) {
        r -= WORD_RADIX;
        q += 1;
    } else if (r < WORD_MIN) {
        r += WORD_RADIX;
        q -= 1;
    }
    lo = static_cast<int32_t>(r);
    hi = static_cast<int32_t>(q);
}

inline int64_t unpack_word30_pair(int32_t lo, int32_t hi) {
    return static_cast<int64_t>(hi) * WORD_RADIX + static_cast<int64_t>(lo);
}

inline uint8_t encode_tryte(int32_t signed_val) {
    if (signed_val < -TRYTE_OFFSET || signed_val > TRYTE_OFFSET) {
        throw std::out_of_range("tryte out of [-121, +121] range");
    }
    return static_cast<uint8_t>(signed_val + TRYTE_OFFSET);
}

inline int32_t decode_tryte(uint8_t b) {
    if (b > TRYTE_MAX_BYTE) {
        throw std::out_of_range("byte > 242 violates Pure Base-3");
    }
    return static_cast<int32_t>(b) - TRYTE_OFFSET;
}

// Convert 15-trit balanced ternary word <-> array of 15 trits (index 0 = LSB)
inline std::array<int8_t, NUM_TRITS_WORD> word_to_trits(int32_t v) {
    std::array<int8_t, NUM_TRITS_WORD> out{};
    int32_t cur = clamp_word(v);
    for (int i = 0; i < NUM_TRITS_WORD; ++i) {
        int32_t rem = cur % 3;
        cur /= 3;
        if (rem == 2) {
            rem = -1;
            cur += 1;
        } else if (rem == -2) {
            rem = 1;
            cur -= 1;
        }
        out[i] = static_cast<int8_t>(rem);
    }
    return out;
}

inline int32_t trits_to_word(const std::array<int8_t, NUM_TRITS_WORD>& trits) {
    int32_t acc = 0;
    int32_t pow3 = 1;
    for (int i = 0; i < NUM_TRITS_WORD; ++i) {
        acc += static_cast<int32_t>(trits[i]) * pow3;
        pow3 *= 3;
    }
    return acc;
}

inline std::string word_to_trit_str(int32_t v) {
    auto trits = word_to_trits(v);
    std::string s;
    s.reserve(NUM_TRITS_WORD);
    bool started = false;
    for (int i = NUM_TRITS_WORD - 1; i >= 0; --i) {
        if (trits[i] != 0) started = true;
        if (started || i == 0) {
            s.push_back(trits[i] > 0 ? '+' : (trits[i] < 0 ? '-' : '0'));
        }
    }
    return "t(" + s + ")";
}

inline int32_t parse_trit_literal(const std::string& lit) {
    // Accepts "t(+0-+-)" or "+0-+-"
    std::string body = lit;
    if (body.size() >= 3 && body[0] == 't' && body[1] == '(' && body.back() == ')') {
        body = body.substr(2, body.size() - 3);
    }
    if (body.empty() || body.size() > NUM_TRITS_WORD) {
        throw std::invalid_argument("invalid trit literal length: " + lit);
    }
    int32_t acc = 0;
    for (char ch : body) {
        acc *= 3;
        if (ch == '+') acc += 1;
        else if (ch == '-') acc -= 1;
        else if (ch == '0') acc += 0;
        else throw std::invalid_argument("invalid trit char in literal: " + lit);
    }
    return acc;
}

// Parse decimal-exact fixed-point literal: "f(0.002)" -> 20, "f(180.0)" -> 1800000, "f(-0.95)" -> -9500
inline int32_t parse_fixed_literal(const std::string& lit) {
    std::string body = lit;
    if (body.size() >= 3 && (body[0] == 'f' || body[0] == 'F') && body[1] == '(' && body.back() == ')') {
        body = body.substr(2, body.size() - 3);
    }
    if (body.empty()) {
        throw std::invalid_argument("empty fixed-point literal: " + lit);
    }
    size_t idx = 0;
    int64_t sign = 1;
    if (body[idx] == '-') {
        sign = -1;
        ++idx;
    } else if (body[idx] == '+') {
        ++idx;
    }
    if (idx >= body.size()) {
        throw std::invalid_argument("invalid fixed-point literal: " + lit);
    }

    int64_t int_part = 0;
    int64_t frac_part = 0;
    int frac_digits = 0;
    bool seen_dot = false;
    bool seen_digit = false;

    for (; idx < body.size(); ++idx) {
        char ch = body[idx];
        if (ch == '.') {
            if (seen_dot) throw std::invalid_argument("multiple dots in fixed-point literal: " + lit);
            seen_dot = true;
            continue;
        }
        if (ch < '0' || ch > '9') {
            throw std::invalid_argument("invalid char in fixed-point literal: " + lit);
        }
        seen_digit = true;
        int d = ch - '0';
        if (!seen_dot) {
            int_part = int_part * 10 + d;
            if (int_part > 718) {
                throw std::out_of_range("fixed-point literal outside 15-trit balanced range: " + lit);
            }
        } else {
            if (frac_digits < 4) {
                static constexpr int64_t mult[4] = {1000, 100, 10, 1};
                frac_part += static_cast<int64_t>(d) * mult[frac_digits];
                ++frac_digits;
            } else if (d != 0) {
                throw std::invalid_argument("fixed-point literal exceeds 4 decimal places (scale=10000): " + lit);
            }
        }
    }
    if (!seen_digit) {
        throw std::invalid_argument("no digits in fixed-point literal: " + lit);
    }
    int64_t val = sign * (int_part * FIXED_SCALE + frac_part);
    if (val < WORD_MIN || val > WORD_MAX) {
        throw std::out_of_range("fixed-point literal outside 15-trit balanced range [-7174453, +7174453]: " + lit);
    }
    return static_cast<int32_t>(val);
}

// Encode/decode 15-trit word as 3 Pure Base-3 tryte bytes (LSB tryte first)
inline std::array<uint8_t, 3> encode_word_bytes(int32_t v) {
    auto trits = word_to_trits(v);
    std::array<uint8_t, 3> bytes{};
    for (int k = 0; k < 3; ++k) {
        int32_t tval = 0;
        int32_t p = 1;
        for (int j = 0; j < 5; ++j) {
            tval += static_cast<int32_t>(trits[k * 5 + j]) * p;
            p *= 3;
        }
        bytes[k] = encode_tryte(tval);
    }
    return bytes;
}

inline int32_t decode_word_bytes(uint8_t b0, uint8_t b1, uint8_t b2) {
    int32_t v0 = decode_tryte(b0);
    int32_t v1 = decode_tryte(b1);
    int32_t v2 = decode_tryte(b2);
    return v0 + v1 * 243 + v2 * 59049;
}

// Pure trit-wise ALU operations
inline int32_t trit_not(int32_t a) {
    return -clamp_word(a);
}

inline int32_t trit_min(int32_t a, int32_t b) {
    auto ta = word_to_trits(a);
    auto tb = word_to_trits(b);
    std::array<int8_t, NUM_TRITS_WORD> out{};
    for (int i = 0; i < NUM_TRITS_WORD; ++i) {
        out[i] = (ta[i] < tb[i]) ? ta[i] : tb[i];
    }
    return trits_to_word(out);
}

inline int32_t trit_max(int32_t a, int32_t b) {
    auto ta = word_to_trits(a);
    auto tb = word_to_trits(b);
    std::array<int8_t, NUM_TRITS_WORD> out{};
    for (int i = 0; i < NUM_TRITS_WORD; ++i) {
        out[i] = (ta[i] > tb[i]) ? ta[i] : tb[i];
    }
    return trits_to_word(out);
}

// 3-phase cyclic trit rotation (-1 -> 0 -> +1 -> -1 for dir=+1; reverse for dir=-1)
inline int32_t trit_rot(int32_t a, int8_t dir) {
    if (dir == 0) return clamp_word(a);
    auto ta = word_to_trits(a);
    std::array<int8_t, NUM_TRITS_WORD> out{};
    for (int i = 0; i < NUM_TRITS_WORD; ++i) {
        int shifted = (static_cast<int>(ta[i]) + 1 + (dir > 0 ? 1 : 2)) % 3;
        out[i] = static_cast<int8_t>(shifted - 1);
    }
    return trits_to_word(out);
}

// Verify every byte in a .titb buffer is strictly <= 242
inline size_t count_bad_base3_bytes(const std::vector<uint8_t>& buf) {
    size_t bad = 0;
    for (uint8_t b : buf) {
        if (b > TRYTE_MAX_BYTE) ++bad;
    }
    return bad;
}

struct Inst {
    uint8_t op = 0;
    uint8_t a  = 0;
    uint8_t b  = 0;
    uint8_t c  = 0;
    uint8_t d  = 0;
    uint8_t e  = 0;
};

struct Program {
    uint8_t default_shelf = 0;
    uint8_t default_tower = 0;
    std::vector<Inst> code;
};

inline std::vector<uint8_t> serialize_program(const Program& prog) {
    if (prog.default_shelf > TRYTE_MAX_BYTE) {
        throw std::out_of_range("shelf must be in 0..242");
    }
    std::vector<uint8_t> out;
    out.reserve(HEADER_BYTES + prog.code.size() * INST_BYTES);
    // "TIT01" ASCII bytes: 84, 73, 84, 48, 49 (all <= 242)
    out.push_back('T');
    out.push_back('I');
    out.push_back('T');
    out.push_back('0');
    out.push_back('1');
    out.push_back(prog.default_shelf);
    auto len_bytes = encode_word_bytes(static_cast<int32_t>(prog.code.size()));
    out.push_back(len_bytes[0]);
    out.push_back(len_bytes[1]);
    out.push_back(len_bytes[2]);
    for (const auto& ins : prog.code) {
        out.push_back(ins.op);
        out.push_back(ins.a);
        out.push_back(ins.b);
        out.push_back(ins.c);
        out.push_back(ins.d);
        out.push_back(ins.e);
    }
    if (count_bad_base3_bytes(out) != 0) {
        throw std::runtime_error("serialized .titb contains byte > 242");
    }
    return out;
}

inline Program deserialize_program(const std::vector<uint8_t>& buf) {
    if (buf.size() < HEADER_BYTES) {
        throw std::runtime_error("invalid .titb: too short");
    }
    if (count_bad_base3_bytes(buf) != 0) {
        throw std::runtime_error("invalid .titb: contains byte > 242 (Pure Base-3 violation)");
    }
    if (buf[0] != 'T' || buf[1] != 'I' || buf[2] != 'T' || buf[3] != '0' || buf[4] != '1') {
        throw std::runtime_error("invalid .titb: bad magic");
    }
    Program prog;
    prog.default_shelf = buf[5];
    int32_t n = decode_word_bytes(buf[6], buf[7], buf[8]);
    if (n < 0 || buf.size() != static_cast<size_t>(HEADER_BYTES + n * INST_BYTES)) {
        throw std::runtime_error("invalid .titb: instruction count mismatch");
    }
    prog.code.resize(static_cast<size_t>(n));
    for (int32_t i = 0; i < n; ++i) {
        size_t off = HEADER_BYTES + static_cast<size_t>(i) * INST_BYTES;
        prog.code[i] = Inst{buf[off], buf[off + 1], buf[off + 2], buf[off + 3], buf[off + 4], buf[off + 5]};
    }
    return prog;
}

}  // namespace tit
