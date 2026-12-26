#pragma once

#include "tit_wave.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#if !defined(TIT_NO_ZLIB)
#include <zlib.h>
#endif

namespace tit {

constexpr uint8_t SLIF4_VERSION_1 = 1;
constexpr uint8_t SLIF4_FLAG_TIT_FOLD_PB3  = 2;  // Raw varlen Pure Base-3 .titw (0 JSON, 0 Hex, 0 zlib overhead)
constexpr uint8_t SLIF4_FLAG_TIT_FOLD_ZLIB = 3;  // zlib(varlen .titw) -> Tight Base-243 (0 JSON, 0 Hex)
constexpr uint8_t SLIF4_MK_EOF = 243;
constexpr size_t SLIF4_HDR_BYTES = 44;  // 6 magic + 1 ver + 1 flags + 4 comp_len + 32 sha256
constexpr size_t SLIF4_MAX_BYTES = 128 * 1024 * 1024;

// Exact operand byte count per opcode for lossless Variable-Length Tryte Packing (all bytes 0..242)
inline uint8_t op_arity_bytes(uint8_t op) {
    switch (static_cast<Op>(op)) {
        case Op::HALT:
        case Op::RET:
            return 0;  // 1 B total
        case Op::JMP:
        case Op::SHELF:
        case Op::PHASE:
        case Op::AIRLOCK_OUT:
        case Op::CALL:
            return 1;  // 2 B total
        case Op::MOV:
        case Op::TNOT:
        case Op::TSIGN:
        case Op::AIRLOCK_IN:
        case Op::TABS:
            return 2;  // 3 B total
        case Op::TADD:
        case Op::TSUB:
        case Op::TMUL:
        case Op::TMIN:
        case Op::TMAX:
        case Op::TCMP:
        case Op::TROT:
        case Op::LOAD:
        case Op::STORE:
        case Op::TFMUL:
        case Op::TFDIV:
        case Op::TCLAMP:
            return 3;  // 4 B total
        case Op::LDI:
        case Op::BR3:
            return 4;  // 5 B total
        default:
            throw std::runtime_error("unknown opcode in TiT-Fold varlen packer");
    }
}

// Lossless Variable-Length Tryte Wave Packing ("TF2" single-tower / "TF3" 2-tryte tower_id:shelf_f)
// Every single byte is strictly in 0..242 (bad_bytes == 0)!
inline std::vector<uint8_t> pack_wave_varlen(const WaveBundle& bundle) {
    if (bundle.shelves.size() > TRYTE_MAX_BYTE) {
        throw std::runtime_error("TiT-Fold shelf count > 242");
    }
    bool has_tower = false;
    for (const auto& sh : bundle.shelves) {
        if (sh.tower_id > MAX_TOWER_ID) {
            throw std::runtime_error("TiT-Fold tower_id > MAX_TOWER_ID");
        }
        if (sh.tower_id > 0) has_tower = true;
    }
    std::vector<uint8_t> out;
    out.push_back('T');                       // 84 <= 242
    out.push_back('F');                       // 70 <= 242
    out.push_back(has_tower ? '3' : '2');     // 51 / 50 <= 242
    out.push_back(bundle.phase_mask);
    out.push_back(static_cast<uint8_t>(bundle.shelves.size()));
    for (const auto& sh : bundle.shelves) {
        if (has_tower) out.push_back(sh.tower_id);
        out.push_back(sh.shelf_f);
        for (int ph = 0; ph < 3; ++ph) {
            bool keep = (bundle.phase_mask & (1u << ph)) != 0;
            size_t cnt = keep ? sh.rails[static_cast<size_t>(ph)].size() : 0;
            if (cnt > TRYTE_MAX_BYTE) {
                throw std::runtime_error("TiT-Fold rail > 242 insts");
            }
            out.push_back(static_cast<uint8_t>(cnt));
        }
        for (int ph = 0; ph < 3; ++ph) {
            bool keep = (bundle.phase_mask & (1u << ph)) != 0;
            if (!keep) continue;
            for (const auto& ins : sh.rails[static_cast<size_t>(ph)]) {
                uint8_t ar = op_arity_bytes(ins.op);
                out.push_back(ins.op);
                if (ar >= 1) out.push_back(ins.a);
                if (ar >= 2) out.push_back(ins.b);
                if (ar >= 3) out.push_back(ins.c);
                if (ar >= 4) out.push_back(ins.d);
            }
        }
    }
    if (count_bad_base3_bytes(out) != 0) {
        throw std::runtime_error("TiT-Fold varlen output violated Pure Base-3 (>242)");
    }
    return out;
}

inline WaveBundle unpack_wave_varlen(const std::vector<uint8_t>& buf) {
    if (buf.size() < 5 || buf[0] != 'T' || buf[1] != 'F' || (buf[2] != '2' && buf[2] != '3')) {
        throw std::runtime_error("invalid TiT-Fold varlen magic");
    }
    if (count_bad_base3_bytes(buf) != 0) {
        throw std::runtime_error("TiT-Fold varlen buffer contains byte > 242");
    }
    const bool has_tower = (buf[2] == '3');
    WaveBundle b;
    b.phase_mask = buf[3];
    uint8_t n_shelves = buf[4];
    size_t pos = 5;
    b.shelves.reserve(n_shelves);
    for (uint8_t si = 0; si < n_shelves; ++si) {
        size_t hdr_need = has_tower ? 5U : 4U;
        if (pos + hdr_need > buf.size()) throw std::runtime_error("truncated TiT-Fold shelf header");
        ShelfWave sh;
        if (has_tower) {
            sh.tower_id = buf[pos++];
            if (sh.tower_id > MAX_TOWER_ID) {
                throw std::runtime_error("TiT-Fold tower_id > MAX_TOWER_ID");
            }
        }
        sh.shelf_f = buf[pos++];
        uint8_t cnts[3] = {buf[pos], buf[pos + 1], buf[pos + 2]};
        pos += 3;
        for (int ph = 0; ph < 3; ++ph) {
            sh.rails[static_cast<size_t>(ph)].reserve(cnts[ph]);
            for (uint8_t i = 0; i < cnts[ph]; ++i) {
                if (pos >= buf.size()) throw std::runtime_error("truncated TiT-Fold opcode");
                Inst ins{};
                ins.op = buf[pos++];
                uint8_t ar = op_arity_bytes(ins.op);
                if (pos + ar > buf.size()) throw std::runtime_error("truncated TiT-Fold operands");
                if (ar >= 1) ins.a = buf[pos++];
                if (ar >= 2) ins.b = buf[pos++];
                if (ar >= 3) ins.c = buf[pos++];
                if (ar >= 4) ins.d = buf[pos++];
                sh.rails[static_cast<size_t>(ph)].push_back(ins);
            }
        }
        b.shelves.push_back(std::move(sh));
    }
    if (pos != buf.size()) throw std::runtime_error("trailing bytes in TiT-Fold varlen payload");
    return b;
}

// ----------------------------------------------------------------------------
// Portable C++17 SHA-256 (Zero external crypto deps)
// ----------------------------------------------------------------------------
inline std::array<uint8_t, 32> sha256_bytes(const uint8_t* data, size_t len) {
    static constexpr uint32_t K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };
    auto rotr = [](uint32_t x, uint32_t n) -> uint32_t { return (x >> n) | (x << (32 - n)); };

    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    };

    size_t padded_len = ((len + 9 + 63) / 64) * 64;
    std::vector<uint8_t> msg(padded_len, 0);
    if (len > 0) std::memcpy(msg.data(), data, len);
    msg[len] = 0x80;
    uint64_t bit_len = static_cast<uint64_t>(len) * 8ULL;
    for (int i = 0; i < 8; ++i) {
        msg[padded_len - 1 - i] = static_cast<uint8_t>((bit_len >> (i * 8)) & 0xFF);
    }

    for (size_t off = 0; off < padded_len; off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(msg[off + i * 4]) << 24) |
                   (static_cast<uint32_t>(msg[off + i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(msg[off + i * 4 + 2]) << 8) |
                   (static_cast<uint32_t>(msg[off + i * 4 + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::array<uint8_t, 32> out{};
    for (int i = 0; i < 8; ++i) {
        out[i * 4 + 0] = static_cast<uint8_t>((h[i] >> 24) & 0xFF);
        out[i * 4 + 1] = static_cast<uint8_t>((h[i] >> 16) & 0xFF);
        out[i * 4 + 2] = static_cast<uint8_t>((h[i] >> 8) & 0xFF);
        out[i * 4 + 3] = static_cast<uint8_t>(h[i] & 0xFF);
    }
    return out;
}

inline std::string bytes_to_hex(const uint8_t* data, size_t len) {
    static constexpr char HEX[] = "0123456789abcdef";
    std::string s;
    s.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        s.push_back(HEX[(data[i] >> 4) & 0xF]);
        s.push_back(HEX[data[i] & 0xF]);
    }
    return s;
}

inline std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
    if (hex.size() % 2 != 0) throw std::runtime_error("invalid hex length");
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
        throw std::runtime_error("invalid hex char");
    };
    std::vector<uint8_t> out(hex.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<uint8_t>((nib(hex[i * 2]) << 4) | nib(hex[i * 2 + 1]));
    }
    return out;
}

// ----------------------------------------------------------------------------
// Bit-Exact Tight Base-243 (98 B <-> 99 B) matching alab333.spherelife 100%
// ----------------------------------------------------------------------------
inline std::vector<uint8_t> tight_base243_encode(const std::vector<uint8_t>& raw) {
    if (raw.empty()) return {};
    std::vector<uint8_t> out;
    out.reserve(raw.size() + (raw.size() / 98) + 2);

    size_t pos = 0;
    while (pos < raw.size()) {
        size_t clen = std::min<size_t>(98, raw.size() - pos);
        size_t olen = clen + 1;
        // Work buffer holds big-endian base-256 integer
        std::vector<uint8_t> num(raw.begin() + static_cast<ptrdiff_t>(pos),
                                 raw.begin() + static_cast<ptrdiff_t>(pos + clen));
        std::vector<uint8_t> digits(olen, 0);

        for (int idx = static_cast<int>(olen) - 1; idx >= 0; --idx) {
            uint32_t rem = 0;
            for (size_t k = 0; k < num.size(); ++k) {
                uint32_t cur = (rem << 8) | num[k];
                num[k] = static_cast<uint8_t>(cur / 243);
                rem = cur % 243;
            }
            digits[static_cast<size_t>(idx)] = static_cast<uint8_t>(rem);
        }
        for (uint8_t z : num) {
            if (z != 0) throw std::runtime_error("tight_base243_encode overflow");
        }
        out.insert(out.end(), digits.begin(), digits.end());
        pos += clen;
    }
    return out;
}

inline std::vector<uint8_t> tight_base243_decode(const uint8_t* pb3, size_t pb3_len, size_t orig_len) {
    if (orig_len == 0) {
        if (pb3_len != 0) throw std::runtime_error("non-empty Base-243 payload for orig_len == 0");
        return {};
    }
    size_t n_full = orig_len / 98;
    size_t rem_len = orig_len % 98;
    size_t expected_len = n_full * 99 + (rem_len ? (rem_len + 1) : 0);
    if (pb3_len != expected_len) {
        throw std::runtime_error("Base-243 length mismatch");
    }
    for (size_t i = 0; i < pb3_len; ++i) {
        if (pb3[i] >= 243) {
            throw std::runtime_error("Non-Pure-Base-3 byte (>=243) inside SLIF4 payload");
        }
    }

    std::vector<uint8_t> out;
    out.reserve(orig_len);

    auto decode_block = [&](const uint8_t* blk, size_t in_len, size_t out_len) {
        std::vector<uint8_t> num(out_len, 0);
        for (size_t i = 0; i < in_len; ++i) {
            uint32_t carry = blk[i];
            for (int k = static_cast<int>(out_len) - 1; k >= 0; --k) {
                uint32_t cur = static_cast<uint32_t>(num[static_cast<size_t>(k)]) * 243U + carry;
                num[static_cast<size_t>(k)] = static_cast<uint8_t>(cur & 0xFFU);
                carry = cur >> 8;
            }
            if (carry != 0) {
                throw std::runtime_error("Corrupt Base-243 block overflow");
            }
        }
        out.insert(out.end(), num.begin(), num.end());
    };

    size_t pos = 0;
    for (size_t b = 0; b < n_full; ++b) {
        decode_block(pb3 + pos, 99, 98);
        pos += 99;
    }
    if (rem_len) {
        decode_block(pb3 + pos, rem_len + 1, rem_len);
    }
    return out;
}

// ----------------------------------------------------------------------------
// zlib compress / inflate helpers (optional: -DTIT_NO_ZLIB compiles with 0 external libs)
// ----------------------------------------------------------------------------
inline std::vector<uint8_t> zlib_compress_buf(const std::string& raw) {
#if !defined(TIT_NO_ZLIB)
    uLongf bound = compressBound(static_cast<uLong>(raw.size()));
    std::vector<uint8_t> comp(bound);
    int rc = compress2(comp.data(), &bound,
                       reinterpret_cast<const Bytef*>(raw.data()),
                       static_cast<uLong>(raw.size()), 6);
    if (rc != Z_OK) throw std::runtime_error("zlib compress2 failed");
    comp.resize(bound);
    return comp;
#else
    (void)raw;
    throw std::runtime_error("zlib unavailable (built with TIT_NO_ZLIB; use raw Pure Base-3 .TiTF)");
#endif
}

inline std::string zlib_decompress_buf(const std::vector<uint8_t>& comp, size_t max_out = SLIF4_MAX_BYTES) {
#if !defined(TIT_NO_ZLIB)
    z_stream zs{};
    if (inflateInit(&zs) != Z_OK) throw std::runtime_error("zlib inflateInit failed");
    zs.next_in = const_cast<Bytef*>(comp.data());
    zs.avail_in = static_cast<uInt>(comp.size());

    std::string out;
    std::array<char, 16384> chunk{};
    int rc = Z_OK;
    while (rc != Z_STREAM_END) {
        zs.next_out = reinterpret_cast<Bytef*>(chunk.data());
        zs.avail_out = static_cast<uInt>(chunk.size());
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc != Z_OK && rc != Z_STREAM_END) {
            inflateEnd(&zs);
            throw std::runtime_error("corrupt SLIF4 zlib payload");
        }
        size_t produced = chunk.size() - zs.avail_out;
        if (out.size() + produced > max_out) {
            inflateEnd(&zs);
            throw std::runtime_error("SLIF4 envelope exceeds max_out ceiling");
        }
        out.append(chunk.data(), produced);
    }
    bool trailing = (zs.avail_in != 0);
    inflateEnd(&zs);
    if (trailing) throw std::runtime_error("unexpected trailing bytes after SLIF4 zlib stream");
    return out;
#else
    (void)comp;
    (void)max_out;
    throw std::runtime_error("zlib unavailable (built with TIT_NO_ZLIB; use raw Pure Base-3 .TiTF)");
#endif
}

// ----------------------------------------------------------------------------
// SLIF4\x00 Container Read / Verify / Wrap / Unwrap
// ----------------------------------------------------------------------------
inline bool is_slif4_magic(const std::vector<uint8_t>& buf) {
    return buf.size() >= 6 &&
           buf[0] == 'S' && buf[1] == 'L' && buf[2] == 'I' &&
           buf[3] == 'F' && buf[4] == '4' && buf[5] == 0;
}

struct Slif4Info {
    bool valid = false;
    uint8_t version = 0;
    uint8_t flags = 0;
    uint32_t comp_len = 0;
    size_t bad_bytes = 0;
    std::string sha256_hex;
    std::string envelope_json;
    std::vector<uint8_t> folded_titw_bytes;  // populated when flags == 2 or 3 (TiT-Fold)
};

inline Slif4Info slif4_decode(const std::vector<uint8_t>& blob) {
    if (blob.size() < SLIF4_HDR_BYTES + 1) {
        throw std::runtime_error("SLIF4 blob too short");
    }
    if (!is_slif4_magic(blob)) {
        throw std::runtime_error("invalid SLIF4\\x00 magic");
    }
    Slif4Info info;
    info.version = blob[6];
    info.flags = blob[7];
    if (info.version != SLIF4_VERSION_1 || info.flags > SLIF4_FLAG_TIT_FOLD_ZLIB) {
        throw std::runtime_error("unsupported SLIF4 version/flags");
    }
    info.comp_len = static_cast<uint32_t>(blob[8]) |
                    (static_cast<uint32_t>(blob[9]) << 8) |
                    (static_cast<uint32_t>(blob[10]) << 16) |
                    (static_cast<uint32_t>(blob[11]) << 24);
    if (info.comp_len > SLIF4_MAX_BYTES) {
        throw std::runtime_error("SLIF4 comp_len exceeds ceiling");
    }

    const uint8_t* pb3_stream = blob.data() + SLIF4_HDR_BYTES;
    size_t pb3_stream_len = blob.size() - SLIF4_HDR_BYTES;
    if (pb3_stream[pb3_stream_len - 1] != SLIF4_MK_EOF) {
        throw std::runtime_error("SLIF4 missing trailing MK_EOF (243)");
    }

    // Verify Pure Base-3 body (all bytes strictly 0..242)
    size_t pb3_body_len = pb3_stream_len - 1;
    size_t bad = 0;
    for (size_t i = 0; i < pb3_body_len; ++i) {
        if (pb3_stream[i] >= 243) ++bad;
    }
    info.bad_bytes = bad;
    if (bad != 0) {
        throw std::runtime_error("SLIF4 Pure Base-3 violation: bad_bytes > 0");
    }

    // Verify SHA-256(pb3_stream) == header[12..44]
    auto got_sha = sha256_bytes(pb3_stream, pb3_stream_len);
    if (std::memcmp(got_sha.data(), blob.data() + 12, 32) != 0) {
        throw std::runtime_error("SLIF4 SHA-256 integrity mismatch (tampered)");
    }
    info.sha256_hex = bytes_to_hex(got_sha.data(), 32);

    if (info.flags == SLIF4_FLAG_TIT_FOLD_PB3) {
        if (pb3_body_len != info.comp_len) {
            throw std::runtime_error("TiT-Fold PB3 length mismatch");
        }
        std::vector<uint8_t> varlen(pb3_stream, pb3_stream + pb3_body_len);
        auto bundle = unpack_wave_varlen(varlen);
        info.folded_titw_bytes = serialize_wave(bundle);
        info.valid = true;
        return info;
    }
    if (info.flags == SLIF4_FLAG_TIT_FOLD_ZLIB) {
        auto comp = tight_base243_decode(pb3_stream, pb3_body_len, info.comp_len);
        std::string raw_s = zlib_decompress_buf(comp);
        std::vector<uint8_t> varlen(raw_s.begin(), raw_s.end());
        auto bundle = unpack_wave_varlen(varlen);
        info.folded_titw_bytes = serialize_wave(bundle);
        info.valid = true;
        return info;
    }

    auto comp = tight_base243_decode(pb3_stream, pb3_body_len, info.comp_len);
    info.envelope_json = zlib_decompress_buf(comp);
    info.valid = true;
    return info;
}

// Wrap a WaveBundle into TiT-Fold SLIF4\x00 .tc (auto-picks smallest of raw varlen PB3 vs zlib+PB3)
inline std::vector<uint8_t> slif4_wrap_tit_fold(const WaveBundle& bundle) {
    auto varlen = pack_wave_varlen(bundle);
    std::string varlen_str(reinterpret_cast<const char*>(varlen.data()), varlen.size());
    auto comp = zlib_compress_buf(varlen_str);
    auto pb3_zlib = tight_base243_encode(comp);

    uint8_t chosen_flag = SLIF4_FLAG_TIT_FOLD_PB3;
    uint32_t chosen_len = static_cast<uint32_t>(varlen.size());
    std::vector<uint8_t> pb3_stream = varlen;
    if (pb3_zlib.size() < varlen.size()) {
        chosen_flag = SLIF4_FLAG_TIT_FOLD_ZLIB;
        chosen_len = static_cast<uint32_t>(comp.size());
        pb3_stream = pb3_zlib;
    }
    pb3_stream.push_back(SLIF4_MK_EOF);
    auto digest = sha256_bytes(pb3_stream.data(), pb3_stream.size());

    std::vector<uint8_t> out;
    out.reserve(SLIF4_HDR_BYTES + pb3_stream.size());
    out.push_back('S'); out.push_back('L'); out.push_back('I');
    out.push_back('F'); out.push_back('4'); out.push_back(0);
    out.push_back(SLIF4_VERSION_1);
    out.push_back(chosen_flag);
    out.push_back(static_cast<uint8_t>(chosen_len & 0xFF));
    out.push_back(static_cast<uint8_t>((chosen_len >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((chosen_len >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((chosen_len >> 24) & 0xFF));
    out.insert(out.end(), digest.begin(), digest.end());
    out.insert(out.end(), pb3_stream.begin(), pb3_stream.end());
    return out;
}

// Wrap a Pure Trit .titw wave into a 100% compliant SLIF4\x00 .tc container
// readable by alab333.open_live_tc() AND SphereLifeOnion.from_tc_bytes()!
inline std::vector<uint8_t> slif4_wrap_titw(
    const std::vector<uint8_t>& titw_bytes,
    const std::string& name = "tit_wave",
    const std::string& summary = "TiT Pure Trit 3-Phase Wave") {
    // Validate input is a valid Pure Base-3 .titw first
    auto bundle = deserialize_wave(titw_bytes);
    auto wave_sha = sha256_bytes(titw_bytes.data(), titw_bytes.size());
    std::string wave_sha_hex = bytes_to_hex(wave_sha.data(), 32);
    std::string wave_hex = bytes_to_hex(titw_bytes.data(), titw_bytes.size());

    // Build minimal canonical SphereLife SLIF4/v1 envelope (matching spherelife.py _from_envelope)
    std::ostringstream payload;
    payload << "TITW2_HEX:" << wave_hex;
    std::string delta_payload = payload.str();
    auto layer_sha = sha256_bytes(reinterpret_cast<const uint8_t*>(delta_payload.data()), delta_payload.size());
    std::string layer_sha_hex = bytes_to_hex(layer_sha.data(), 32);

    std::ostringstream env;
    env << "{"
        << "\"causal9d\":{\"links\":[],\"whatif_history\":[]},"
        << "\"cold_archive\":{},\"cold_archive_sha256\":{},"
        << "\"cold_monthly_archive\":{},\"cold_monthly_sha256\":{},"
        << "\"cold_ring_tiers\":{},\"cold_yearly_archive\":{},\"cold_yearly_sha256\":{},"
        << "\"counters\":{\"auto_molts\":0,\"compacted_count\":0,\"evaporated_count\":0,"
        << "\"immune_blocks\":0,\"prompt_zero_skip_hits\":0,\"sovereignty_blocks\":0,"
        << "\"veto_count\":0,\"zero_delta_skips\":0},"
        << "\"current_day\":1,\"current_tick\":1,\"daily_rings\":{},\"drift6d\":{\"history\":[],\"watches\":[]},"
        << "\"fail_streak\":0,"
        << "\"hot_layers\":[{\"compacted_into_day\":null,\"created_tick\":1,\"day\":1,\"delta_payload\":\"" << delta_payload
        << "\",\"evaporated\":false,\"kind\":\"tit_wave\",\"layer_id\":1,\"molted\":false,\"payload_sha256\":\"" << layer_sha_hex
        << "\",\"pinned\":true,\"summary\":\"" << summary << "\",\"ttl_days\":null}],"
        << "\"immune_memory\":[],"
        << "\"last_grown_sha256\":\"" << layer_sha_hex << "\","
        << "\"layer0_locked\":false,\"layer0_name\":\"tit_wave_v2\",\"layer0_sha256\":\"" << wave_sha_hex << "\","
        << "\"layer0_source\":\"\","
        << "\"name\":\"" << name << "\",\"next_id\":2,\"ring_details\":{},"
        << "\"schema\":\"spherelife.slif4/v1\","
        << "\"session_prompt_cache\":{},"
        << "\"sl4d_meta\":{\"decay_policies\":[],\"module_name\":\"" << name
        << "\",\"molt_rules\":[],\"onion_templates\":[],\"voxel_y\":11},"
        << "\"sl6d_drift_watches\":[],\"sl9d_cause_links\":[],\"sl9d_whatif_forks\":[],"
        << "\"state_version\":1"
        << "}";

    auto comp = zlib_compress_buf(env.str());
    auto pb3_body = tight_base243_encode(comp);
    std::vector<uint8_t> pb3_stream = pb3_body;
    pb3_stream.push_back(SLIF4_MK_EOF);
    auto digest = sha256_bytes(pb3_stream.data(), pb3_stream.size());

    std::vector<uint8_t> out;
    out.reserve(SLIF4_HDR_BYTES + pb3_stream.size());
    out.push_back('S'); out.push_back('L'); out.push_back('I');
    out.push_back('F'); out.push_back('4'); out.push_back(0);
    out.push_back(SLIF4_VERSION_1);
    out.push_back(0);  // FLAG_HOT_ONLY
    uint32_t clen = static_cast<uint32_t>(comp.size());
    out.push_back(static_cast<uint8_t>(clen & 0xFF));
    out.push_back(static_cast<uint8_t>((clen >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((clen >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((clen >> 24) & 0xFF));
    out.insert(out.end(), digest.begin(), digest.end());
    out.insert(out.end(), pb3_stream.begin(), pb3_stream.end());
    return out;
}

// Extract embedded TITW2 wave bytes from a TiT-wrapped SLIF4\x00 .tc container (or return empty if non-TiT .tc)
inline std::vector<uint8_t> slif4_extract_titw(const Slif4Info& info) {
    if (!info.folded_titw_bytes.empty()) return info.folded_titw_bytes;
    const std::string marker = "TITW2_HEX:";
    auto pos = info.envelope_json.find(marker);
    if (pos == std::string::npos) return {};
    size_t start = pos + marker.size();
    size_t end = info.envelope_json.find('"', start);
    if (end == std::string::npos) throw std::runtime_error("malformed TITW2_HEX payload in SLIF4");
    return hex_to_bytes(info.envelope_json.substr(start, end - start));
}

// Lightweight JSON string field extractor (zero deps) for titdic inspection of arbitrary ALAB .tc files
inline std::string slif4_json_str_field(const std::string& json, const std::string& key) {
    std::string needle = "\"" + key + "\":\"";
    auto p = json.find(needle);
    if (p == std::string::npos) return "";
    size_t start = p + needle.size();
    size_t end = start;
    while (end < json.size() && json[end] != '"') {
        if (json[end] == '\\' && end + 1 < json.size()) end += 2;
        else ++end;
    }
    return json.substr(start, end - start);
}

}  // namespace tit
