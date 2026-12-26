#pragma once

#include "tit_slif4.hpp"

#if defined(__APPLE__) && !defined(TIT_NO_APPLE_COMPRESSION)
#include <compression.h>
#define TIT_HAS_APPLE_COMPRESSION 1
#else
#define TIT_HAS_APPLE_COMPRESSION 0
#endif
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

namespace tit {

constexpr uint8_t TITF_MODE_RAW_SUBBYTE = 0;  // Raw Sub-Byte Pure Base-3 (0..242)
constexpr uint8_t TITF_MODE_ZLIB9_PB3   = 1;  // zlib level 9 -> Tight Base-243
constexpr uint8_t TITF_MODE_LZMA_PB3    = 2;  // macOS native LZMA -> Tight Base-243

// ----------------------------------------------------------------------------
// Sub-Byte Tryte Packing (100% Pure Base-3: every single byte strictly 0..242!)
// Header byte 0:
//   0..7   : legacy v0.2 phase_mask (tower_id=0, n_shelves in 0..242)
//   8..15  : v0.3 2-tryte mode (8 + phase_mask; 2-byte n_shelves, tower_id per shelf)
// Tag map (0..242):
//   0..179   : op * 9 + reg_a   (for op in 0..19, reg_a in 0..8)
//   180..206 : STORE(bank, src) = 180 + bank * 9 + src_reg  (+1 B addr = 2 B total!)
//   207      : HALT             (1 B total!)
//   208      : JMP              (+1 B rel = 2 B total!)
//   209      : RET              (1 B total!)
//   210..218 : LDI_SMALL(reg)   = 210 + reg (+1 B signed tryte -121..+121 = 2 B total!)
//   219      : CALL             (+1 B rel = 2 B total!)
//   220      : TFMUL            (+1 B dst, +1 B s1*9+s2 = 3 B total!)
//   221      : TFDIV            (+1 B dst, +1 B s1*9+s2 = 3 B total!)
//   222      : TABS             (+1 B dst*9+s1 = 2 B total!)
//   223      : TCLAMP           (+1 B dst, +1 B lo*9+hi = 3 B total!)
//   224..242 : reserved
// ----------------------------------------------------------------------------
inline std::vector<uint8_t> pack_wave_subbyte(const WaveBundle& bundle) {
    if (bundle.phase_mask > MASK_ALL_3P) {
        throw std::runtime_error("invalid phase_mask in TiTF sub-byte packer");
    }
    constexpr size_t MAX_SUBBYTE_SHELVES = 243ULL * 243ULL - 1ULL;
    if (bundle.shelves.size() > MAX_SUBBYTE_SHELVES) {
        throw std::runtime_error("too many shelves in TiTF sub-byte packer");
    }
    bool has_tower = false;
    for (const auto& sh : bundle.shelves) {
        if (sh.tower_id > MAX_TOWER_ID) throw std::runtime_error("TiTF tower_id > 80");
        if (sh.shelf_f > TRYTE_MAX_BYTE) throw std::runtime_error("TiTF shelf_f > 242");
        if (sh.tower_id != 0) has_tower = true;
    }
    bool use_2t_ext = has_tower || (bundle.shelves.size() > TRYTE_MAX_BYTE);

    std::vector<uint8_t> out;
    if (!use_2t_ext) {
        out.push_back(bundle.phase_mask);
        out.push_back(static_cast<uint8_t>(bundle.shelves.size()));
    } else {
        out.push_back(static_cast<uint8_t>(8 + bundle.phase_mask));
        out.push_back(static_cast<uint8_t>(bundle.shelves.size() % 243));
        out.push_back(static_cast<uint8_t>(bundle.shelves.size() / 243));
    }

    for (const auto& sh : bundle.shelves) {
        if (use_2t_ext) out.push_back(sh.tower_id);
        out.push_back(sh.shelf_f);
        for (int ph = 0; ph < 3; ++ph) {
            bool keep = (bundle.phase_mask & (1u << ph)) != 0;
            size_t cnt = keep ? sh.rails[static_cast<size_t>(ph)].size() : 0;
            if (cnt > TRYTE_MAX_BYTE) throw std::runtime_error("TiTF rail > 242 insts");
            out.push_back(static_cast<uint8_t>(cnt));
        }
        for (int ph = 0; ph < 3; ++ph) {
            bool keep = (bundle.phase_mask & (1u << ph)) != 0;
            if (!keep) continue;
            for (const auto& ins : sh.rails[static_cast<size_t>(ph)]) {
                Op op = static_cast<Op>(ins.op);
                if (op == Op::HALT) {
                    out.push_back(207);
                } else if (op == Op::JMP) {
                    out.push_back(208);
                    out.push_back(ins.a);
                } else if (op == Op::RET) {
                    out.push_back(209);
                } else if (op == Op::CALL) {
                    out.push_back(219);
                    out.push_back(ins.a);
                } else if (op == Op::TFMUL) {
                    out.push_back(220);
                    out.push_back(ins.a);
                    out.push_back(static_cast<uint8_t>(ins.b * 9 + ins.c));
                } else if (op == Op::TFDIV) {
                    out.push_back(221);
                    out.push_back(ins.a);
                    out.push_back(static_cast<uint8_t>(ins.b * 9 + ins.c));
                } else if (op == Op::TABS) {
                    out.push_back(222);
                    out.push_back(static_cast<uint8_t>(ins.a * 9 + ins.b));
                } else if (op == Op::TCLAMP) {
                    out.push_back(223);
                    out.push_back(ins.a);
                    out.push_back(static_cast<uint8_t>(ins.b * 9 + ins.c));
                } else if (op == Op::ONION_STEP || op == Op::MOLT_GUARD) {
                    out.push_back(op == Op::ONION_STEP ? 224 : 225);
                    out.push_back(static_cast<uint8_t>(ins.a * 9 + ins.b));
                    out.push_back(ins.c);
                } else if (op == Op::DRIFT_WATCH || op == Op::WHATIF_FORK ||
                           op == Op::TADD30 || op == Op::TSUB30 || op == Op::TMUL30) {
                    uint8_t tag = (op == Op::DRIFT_WATCH) ? 226
                                : (op == Op::WHATIF_FORK) ? 229
                                : (op == Op::TADD30) ? 232
                                : (op == Op::TSUB30) ? 233 : 234;
                    out.push_back(tag);
                    out.push_back(ins.a);
                    out.push_back(static_cast<uint8_t>(ins.b * 9 + ins.c));
                } else if (op == Op::CAUSE_LINK) {
                    out.push_back(227);
                    out.push_back(ins.a);
                    out.push_back(ins.b);
                    out.push_back(ins.c);
                } else if (op == Op::CAUSE_RIPPLE) {
                    out.push_back(228);
                    out.push_back(static_cast<uint8_t>(ins.a * 9 + ins.c));
                    out.push_back(ins.b);
                } else if (op == Op::CONTRACT_CHK) {
                    out.push_back(230);
                    out.push_back(ins.a);
                } else if (op == Op::SOVEREIGN_GATE) {
                    out.push_back(231);
                    out.push_back(static_cast<uint8_t>(ins.a * 9 + ins.b));
                } else if (op == Op::STORE) {
                    out.push_back(static_cast<uint8_t>(180 + ins.a * 9 + ins.c));
                    out.push_back(ins.b);
                } else if (op == Op::LDI) {
                    int32_t val = decode_word_bytes(ins.b, ins.c, ins.d);
                    if (val >= -TRYTE_OFFSET && val <= TRYTE_OFFSET) {
                        out.push_back(static_cast<uint8_t>(210 + ins.a));
                        out.push_back(encode_tryte(val));
                    } else {
                        out.push_back(static_cast<uint8_t>(ins.op * 9 + ins.a));
                        out.push_back(ins.b);
                        out.push_back(ins.c);
                        out.push_back(ins.d);
                    }
                } else if (op == Op::TADD || op == Op::TSUB || op == Op::TMUL ||
                           op == Op::TMIN || op == Op::TMAX || op == Op::TCMP) {
                    // 2 B total: [op*9+dst, src1*9+src2]
                    out.push_back(static_cast<uint8_t>(ins.op * 9 + ins.a));
                    out.push_back(static_cast<uint8_t>(ins.b * 9 + ins.c));
                } else if (op == Op::MOV || op == Op::TNOT || op == Op::TSIGN || op == Op::AIRLOCK_IN) {
                    // 2 B total: [op*9+dst, src_or_port]
                    out.push_back(static_cast<uint8_t>(ins.op * 9 + ins.a));
                    out.push_back(ins.b);
                } else if (op == Op::AIRLOCK_OUT) {
                    // 1 B total: [op*9+reg]
                    out.push_back(static_cast<uint8_t>(ins.op * 9 + ins.a));
                } else if (op == Op::TROT) {
                    // 3 B total: [op*9+dst, src, dir_tryte]
                    out.push_back(static_cast<uint8_t>(ins.op * 9 + ins.a));
                    out.push_back(ins.b);
                    out.push_back(ins.c);
                } else if (op == Op::LOAD) {
                    // 3 B total (2 B if addr < 81): [op*9+dst, bank, addr]
                    out.push_back(static_cast<uint8_t>(ins.op * 9 + ins.a));
                    out.push_back(ins.b);
                    out.push_back(ins.c);
                } else if (op == Op::BR3) {
                    // 4 B total: [op*9+reg, rel_neg, rel_zero, rel_pos]
                    out.push_back(static_cast<uint8_t>(ins.op * 9 + ins.a));
                    out.push_back(ins.b);
                    out.push_back(ins.c);
                    out.push_back(ins.d);
                } else {
                    throw std::runtime_error("unsupported op in TiTF sub-byte packer");
                }
            }
        }
    }
    if (count_bad_base3_bytes(out) != 0) {
        throw std::runtime_error("TiTF sub-byte pack violated Pure Base-3");
    }
    return out;
}

inline WaveBundle unpack_wave_subbyte(const std::vector<uint8_t>& buf) {
    if (buf.size() < 2) throw std::runtime_error("truncated TiTF sub-byte payload");
    if (count_bad_base3_bytes(buf) != 0) throw std::runtime_error("TiTF sub-byte contains byte > 242");
    WaveBundle b;
    bool has_2t_ext = (buf[0] >= 8 && buf[0] <= 15);
    if (buf[0] > 15) throw std::runtime_error("invalid TiTF sub-byte phase_mask");
    size_t pos = 0;
    size_t n_shelves = 0;
    if (!has_2t_ext) {
        b.phase_mask = buf[0];
        n_shelves = buf[1];
        pos = 2;
    } else {
        if (buf.size() < 3) throw std::runtime_error("truncated TiTF v0.3 sub-byte header");
        b.phase_mask = static_cast<uint8_t>(buf[0] - 8);
        n_shelves = static_cast<size_t>(buf[1]) + static_cast<size_t>(buf[2]) * 243ULL;
        pos = 3;
    }
    b.shelves.reserve(n_shelves);

    auto need = [&](size_t n) {
        if (pos + n > buf.size()) throw std::runtime_error("truncated TiTF sub-byte stream");
    };

    for (size_t si = 0; si < n_shelves; ++si) {
        need(has_2t_ext ? 5 : 4);
        ShelfWave sh;
        if (has_2t_ext) {
            sh.tower_id = buf[pos++];
            if (sh.tower_id > MAX_TOWER_ID) throw std::runtime_error("TiTF sub-byte tower_id > 80");
        }
        sh.shelf_f = buf[pos++];
        uint8_t cnts[3] = {buf[pos], buf[pos + 1], buf[pos + 2]};
        pos += 3;
        for (int ph = 0; ph < 3; ++ph) {
            sh.rails[static_cast<size_t>(ph)].reserve(cnts[ph]);
            for (uint8_t i = 0; i < cnts[ph]; ++i) {
                need(1);
                uint8_t tag = buf[pos++];
                Inst ins{};
                if (tag == 207) {
                    ins.op = static_cast<uint8_t>(Op::HALT);
                } else if (tag == 208) {
                    need(1);
                    ins.op = static_cast<uint8_t>(Op::JMP);
                    ins.a = buf[pos++];
                } else if (tag == 209) {
                    ins.op = static_cast<uint8_t>(Op::RET);
                } else if (tag == 219) {
                    need(1);
                    ins.op = static_cast<uint8_t>(Op::CALL);
                    ins.a = buf[pos++];
                } else if (tag == 220 || tag == 221 || tag == 223) {
                    need(2);
                    ins.op = static_cast<uint8_t>(
                        tag == 220 ? Op::TFMUL : (tag == 221 ? Op::TFDIV : Op::TCLAMP));
                    ins.a = buf[pos++];
                    uint8_t pair = buf[pos++];
                    if (ins.a >= NUM_REGS || pair >= 81) {
                        throw std::runtime_error("invalid register pair in TiTF sub-byte stream");
                    }
                    ins.b = static_cast<uint8_t>(pair / 9);
                    ins.c = static_cast<uint8_t>(pair % 9);
                } else if (tag == 222) {
                    need(1);
                    ins.op = static_cast<uint8_t>(Op::TABS);
                    uint8_t pair = buf[pos++];
                    if (pair >= 81) throw std::runtime_error("invalid register pair in TiTF TABS");
                    ins.a = static_cast<uint8_t>(pair / 9);
                    ins.b = static_cast<uint8_t>(pair % 9);
                } else if (tag == 224 || tag == 225) {
                    need(2);
                    ins.op = static_cast<uint8_t>(tag == 224 ? Op::ONION_STEP : Op::MOLT_GUARD);
                    uint8_t pair = buf[pos++];
                    if (pair >= 81) throw std::runtime_error("invalid reg pair in TiTF v2 ONION/MOLT");
                    ins.a = static_cast<uint8_t>(pair / 9);
                    ins.b = static_cast<uint8_t>(pair % 9);
                    ins.c = buf[pos++];
                } else if (tag == 226 || tag == 229 || tag == 232 || tag == 233 || tag == 234) {
                    need(2);
                    ins.op = static_cast<uint8_t>(
                        tag == 226 ? Op::DRIFT_WATCH
                        : (tag == 229 ? Op::WHATIF_FORK
                        : (tag == 232 ? Op::TADD30
                        : (tag == 233 ? Op::TSUB30 : Op::TMUL30))));
                    ins.a = buf[pos++];
                    uint8_t pair = buf[pos++];
                    if (ins.a >= NUM_REGS || pair >= 81) {
                        throw std::runtime_error("invalid reg in TiTF v2 3-reg op");
                    }
                    ins.b = static_cast<uint8_t>(pair / 9);
                    ins.c = static_cast<uint8_t>(pair % 9);
                } else if (tag == 227) {
                    need(3);
                    ins.op = static_cast<uint8_t>(Op::CAUSE_LINK);
                    ins.a = buf[pos++];
                    ins.b = buf[pos++];
                    ins.c = buf[pos++];
                } else if (tag == 228) {
                    need(2);
                    ins.op = static_cast<uint8_t>(Op::CAUSE_RIPPLE);
                    uint8_t pair = buf[pos++];
                    if (pair >= 81) throw std::runtime_error("invalid reg pair in TiTF CAUSE_RIPPLE");
                    ins.a = static_cast<uint8_t>(pair / 9);
                    ins.c = static_cast<uint8_t>(pair % 9);
                    ins.b = buf[pos++];
                } else if (tag == 230) {
                    need(1);
                    ins.op = static_cast<uint8_t>(Op::CONTRACT_CHK);
                    ins.a = buf[pos++];
                } else if (tag == 231) {
                    need(1);
                    ins.op = static_cast<uint8_t>(Op::SOVEREIGN_GATE);
                    uint8_t pair = buf[pos++];
                    if (pair >= 81) throw std::runtime_error("invalid reg pair in TiTF SOVEREIGN_GATE");
                    ins.a = static_cast<uint8_t>(pair / 9);
                    ins.b = static_cast<uint8_t>(pair % 9);
                } else if (tag >= 180 && tag <= 206) {
                    need(1);
                    uint8_t rem = static_cast<uint8_t>(tag - 180);
                    ins.op = static_cast<uint8_t>(Op::STORE);
                    ins.a = static_cast<uint8_t>(rem / 9);
                    ins.c = static_cast<uint8_t>(rem % 9);
                    ins.b = buf[pos++];
                } else if (tag >= 210 && tag <= 218) {
                    need(1);
                    ins.op = static_cast<uint8_t>(Op::LDI);
                    ins.a = static_cast<uint8_t>(tag - 210);
                    auto wb = encode_word_bytes(decode_tryte(buf[pos++]));
                    ins.b = wb[0]; ins.c = wb[1]; ins.d = wb[2];
                } else if (tag < 180) {
                    ins.op = static_cast<uint8_t>(tag / 9);
                    ins.a = static_cast<uint8_t>(tag % 9);
                    Op op = static_cast<Op>(ins.op);
                    if (op == Op::LDI) {
                        need(3);
                        ins.b = buf[pos++]; ins.c = buf[pos++]; ins.d = buf[pos++];
                    } else if (op == Op::TADD || op == Op::TSUB || op == Op::TMUL ||
                               op == Op::TMIN || op == Op::TMAX || op == Op::TCMP) {
                        need(1);
                        uint8_t pair = buf[pos++];
                        ins.b = static_cast<uint8_t>(pair / 9);
                        ins.c = static_cast<uint8_t>(pair % 9);
                    } else if (op == Op::MOV || op == Op::TNOT || op == Op::TSIGN || op == Op::AIRLOCK_IN) {
                        need(1);
                        ins.b = buf[pos++];
                    } else if (op == Op::AIRLOCK_OUT) {
                        // no extra bytes
                    } else if (op == Op::TROT || op == Op::LOAD) {
                        need(2);
                        ins.b = buf[pos++]; ins.c = buf[pos++];
                    } else if (op == Op::BR3) {
                        need(3);
                        ins.b = buf[pos++]; ins.c = buf[pos++]; ins.d = buf[pos++];
                    } else {
                        throw std::runtime_error("unexpected tag in TiTF sub-byte stream");
                    }
                } else {
                    throw std::runtime_error("reserved tag in TiTF sub-byte stream");
                }
                sh.rails[static_cast<size_t>(ph)].push_back(ins);
            }
        }
        b.shelves.push_back(std::move(sh));
    }
    if (pos != buf.size()) throw std::runtime_error("trailing bytes in TiTF sub-byte stream");
    return b;
}

// ----------------------------------------------------------------------------
// macOS Native LZMA via <compression.h> (-lcompression, 0 Homebrew deps)
// Contract: mode-2 Cold LZMA is Apple-only. On Linux/non-Apple hosts,
// lzma_compress_native() intentionally returns empty so encode_titf() selects
// cross-platform Hot .TiTF (raw sub-byte or zlib9 Pure Base-3), while
// lzma_decompress_native() fails closed if handed an Apple-only mode-2 file.
// ----------------------------------------------------------------------------
inline std::vector<uint8_t> lzma_compress_native(const std::vector<uint8_t>& raw) {
#if TIT_HAS_APPLE_COMPRESSION
    if (raw.empty()) return {};
    std::vector<uint8_t> dst(raw.size() + 4096);
    size_t n = compression_encode_buffer(dst.data(), dst.size(), raw.data(), raw.size(), nullptr, COMPRESSION_LZMA);
    if (n == 0) return {};
    dst.resize(n);
    return dst;
#else
    (void)raw;
    return {};
#endif
}

inline std::vector<uint8_t> lzma_decompress_native(const std::vector<uint8_t>& comp, size_t max_out = SLIF4_MAX_BYTES) {
#if TIT_HAS_APPLE_COMPRESSION
    size_t cap = std::max<size_t>(comp.size() * 8, 65536);
    while (cap <= max_out) {
        std::vector<uint8_t> dst(cap);
        size_t n = compression_decode_buffer(dst.data(), dst.size(), comp.data(), comp.size(), nullptr, COMPRESSION_LZMA);
        if (n > 0 && n < cap) {
            dst.resize(n);
            return dst;
        }
        cap *= 4;
    }
    throw std::runtime_error("LZMA decompress failed or exceeded ceiling");
#else
    (void)comp;
    (void)max_out;
    throw std::runtime_error("LZMA decompress unavailable on non-Apple host (use raw/zlib9 .TiTF)");
#endif
}

inline std::vector<uint8_t> zlib9_compress_vec(const std::vector<uint8_t>& raw) {
#if !defined(TIT_NO_ZLIB)
    uLongf bound = compressBound(static_cast<uLong>(raw.size()));
    std::vector<uint8_t> comp(bound);
    int rc = compress2(comp.data(), &bound, raw.data(), static_cast<uLong>(raw.size()), 9);
    if (rc != Z_OK) throw std::runtime_error("zlib9 compress2 failed");
    comp.resize(bound);
    return comp;
#else
    (void)raw;
    return {};
#endif
}

// ----------------------------------------------------------------------------
// .TiTF Container (100% Pure Base-3: EVERY byte including header & checksum <= 242!)
// Layout (10 bytes overhead total):
//   0..1 : "TF" (84, 70)
//   2    : mode (0 = raw sub-byte PB3, 1 = zlib9+PB3, 2 = LZMA+PB3)
//   3..5 : comp_len (15-trit balanced word, 3 bytes 0..242)
//   6..9 : 4-tryte SHA-256 checksum (each byte = sha[i] % 243, strictly 0..242)
//   10.. : Pure Base-3 payload (0..242)
// ----------------------------------------------------------------------------
inline bool is_titf_magic(const std::vector<uint8_t>& buf) {
    return buf.size() >= 10 && buf[0] == 'T' && buf[1] == 'F' && buf[2] <= 2;
}

struct TitfInfo {
    uint8_t mode = 0;
    uint32_t comp_len = 0;
    size_t bad_bytes = 0;
    WaveBundle bundle;
};

inline std::vector<uint8_t> encode_titf(const WaveBundle& bundle, uint8_t* out_mode = nullptr) {
    auto sub = pack_wave_subbyte(bundle);

    uint8_t best_mode = TITF_MODE_RAW_SUBBYTE;
    uint32_t best_orig_len = static_cast<uint32_t>(sub.size());
    std::vector<uint8_t> best_pb3 = sub;

    // Try zlib-9 + Tight Base-243 (skipped automatically when built with TIT_NO_ZLIB)
    auto z9 = zlib9_compress_vec(sub);
    if (!z9.empty()) {
        auto z9_pb3 = tight_base243_encode(z9);
        if (z9_pb3.size() < best_pb3.size()) {
            best_mode = TITF_MODE_ZLIB9_PB3;
            best_orig_len = static_cast<uint32_t>(z9.size());
            best_pb3 = std::move(z9_pb3);
        }
    }

    // Try macOS native LZMA + Tight Base-243
    auto lz = lzma_compress_native(sub);
    if (!lz.empty()) {
        auto lz_pb3 = tight_base243_encode(lz);
        if (lz_pb3.size() < best_pb3.size()) {
            best_mode = TITF_MODE_LZMA_PB3;
            best_orig_len = static_cast<uint32_t>(lz.size());
            best_pb3 = std::move(lz_pb3);
        }
    }

    if (out_mode) *out_mode = best_mode;

    auto sha = sha256_bytes(best_pb3.data(), best_pb3.size());
    auto lb = encode_word_bytes(static_cast<int32_t>(best_orig_len));

    std::vector<uint8_t> out;
    out.reserve(10 + best_pb3.size());
    out.push_back('T');
    out.push_back('F');
    out.push_back(best_mode);
    out.push_back(lb[0]);
    out.push_back(lb[1]);
    out.push_back(lb[2]);
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(sha[static_cast<size_t>(i)] % 243));
    out.insert(out.end(), best_pb3.begin(), best_pb3.end());

    if (count_bad_base3_bytes(out) != 0) {
        throw std::runtime_error(".TiTF output violated Pure Base-3 (>242)");
    }
    return out;
}

inline TitfInfo decode_titf(const std::vector<uint8_t>& buf) {
    if (!is_titf_magic(buf)) throw std::runtime_error("invalid .TiTF magic");
    size_t bad = count_bad_base3_bytes(buf);
    if (bad != 0) throw std::runtime_error(".TiTF Pure Base-3 violation (bad_bytes > 0)");

    TitfInfo info;
    info.mode = buf[2];
    int32_t clen = decode_word_bytes(buf[3], buf[4], buf[5]);
    if (clen < 0) throw std::runtime_error("invalid .TiTF comp_len");
    info.comp_len = static_cast<uint32_t>(clen);
    info.bad_bytes = bad;

    const uint8_t* payload = buf.data() + 10;
    size_t plen = buf.size() - 10;
    auto sha = sha256_bytes(payload, plen);
    for (int i = 0; i < 4; ++i) {
        if (buf[6 + static_cast<size_t>(i)] != static_cast<uint8_t>(sha[static_cast<size_t>(i)] % 243)) {
            throw std::runtime_error(".TiTF checksum mismatch (tampered)");
        }
    }

    std::vector<uint8_t> sub;
    if (info.mode == TITF_MODE_RAW_SUBBYTE) {
        if (plen != info.comp_len) throw std::runtime_error(".TiTF raw length mismatch");
        sub.assign(payload, payload + plen);
    } else if (info.mode == TITF_MODE_ZLIB9_PB3) {
        auto comp = tight_base243_decode(payload, plen, info.comp_len);
        std::string s = zlib_decompress_buf(comp);
        sub.assign(s.begin(), s.end());
    } else if (info.mode == TITF_MODE_LZMA_PB3) {
        auto comp = tight_base243_decode(payload, plen, info.comp_len);
        sub = lzma_decompress_native(comp);
    } else {
        throw std::runtime_error("unsupported .TiTF mode");
    }

    info.bundle = unpack_wave_subbyte(sub);
    return info;
}

}  // namespace tit
