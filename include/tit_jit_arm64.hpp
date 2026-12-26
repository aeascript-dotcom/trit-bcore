#pragma once

#include "tit_core.hpp"
#include "tit_vm.hpp"
#include "tit_wave.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <unordered_map>
#include <vector>

#if defined(__aarch64__) && defined(__APPLE__)
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <sys/mman.h>
#define TIT_HAS_ARM64_JIT 1
#else
#define TIT_HAS_ARM64_JIT 0
#endif

namespace tit {

#if TIT_HAS_ARM64_JIT

// Native Apple Silicon ARM64 JIT Compiler for TiT v1.0 & v2.0 (4-Gear / 3-Phase).
//
// Register allocation (AAPCS64):
//   x19      = JitRuntimeCtx* (callee-saved)
//   w20..w28 = TiT registers t0..t8 (ALL 9 live in real M4 hardware registers!)
//   x29, x30 = fp, lr
//   x9       = steps_remaining (decremented per executed instruction)
//   x10      = WORD_MAX (+7174453) cached for branchless clamp
//   x11      = WORD_MIN (-7174453) cached for branchless clamp
//   x0..x8, x12..x15 = scratch / helper ABI

struct JitCallFrame {
    void* ret_addr = nullptr;
    uint8_t phase = 0;
    uint8_t pad[7] = {0};
};
static_assert(sizeof(JitCallFrame) == 16, "JitCallFrame must be 16 bytes for << 4 shift in CALL/RET");

struct JitRuntimeCtx {
    TritVM* vm = nullptr;
    int32_t* regs_base = nullptr;     // vm->regs.data(), 9 x int32_t
    int32_t* mem_base = nullptr;      // &vm->mem[0][0], layout [3][243]
    uint64_t steps_left = 0;
    int32_t trap_code = 0;            // static_cast<int32_t>(Trap)
    int32_t call_sp = 0;
    uint8_t phase = 0;
    uint8_t shelf = 0;
    uint8_t tower_id = 0;
    uint8_t gear_mask = GEAR_TIT_3P;
    uint8_t human_approved = 0;
    uint8_t in_whatif_sandbox = 0;
    uint8_t halted = 0;
    uint8_t pad0 = 0;
    void* helper_exec = nullptr;      // int32_t (*)(JitRuntimeCtx*, uint64_t packed_inst)
    JitCallFrame call_stack[MAX_CALL_DEPTH];
};

// C-ABI slow-path helper for complex / stateful / airlock / 9D / 30-trit ops.
// Note: regs[0..8] are synced into vm->regs before call and reloaded after call.
// Strictly noexcept so C++ exceptions never unwind across a native JIT frame.
extern "C" inline int32_t tit_jit_helper_exec(JitRuntimeCtx* ctx, uint64_t packed_inst) noexcept {
    try {
        TritVM* vm = ctx->vm;
        vm->phase = ctx->phase;
        vm->shelf = ctx->shelf;
        vm->tower_id = ctx->tower_id;
        vm->gear_mask = ctx->gear_mask;
        vm->human_approved = (ctx->human_approved != 0);
        vm->in_whatif_sandbox = (ctx->in_whatif_sandbox != 0);

        Inst ins{};
        ins.op = static_cast<uint8_t>((packed_inst >> 0) & 0xFFU);
        ins.a  = static_cast<uint8_t>((packed_inst >> 8) & 0xFFU);
        ins.b  = static_cast<uint8_t>((packed_inst >> 16) & 0xFFU);
        ins.c  = static_cast<uint8_t>((packed_inst >> 24) & 0xFFU);
        ins.d  = static_cast<uint8_t>((packed_inst >> 32) & 0xFFU);
        ins.e  = static_cast<uint8_t>((packed_inst >> 40) & 0xFFU);

        int32_t dummy_next_pc = 0;
        bool dummy_halted = false;
        Trap tr = vm->exec_step(ins, 0, 1, dummy_next_pc, dummy_halted, false);

        ctx->phase = vm->phase;
        ctx->shelf = vm->shelf;
        ctx->tower_id = vm->tower_id;
        ctx->gear_mask = vm->gear_mask;
        ctx->human_approved = vm->human_approved ? 1 : 0;
        ctx->in_whatif_sandbox = vm->in_whatif_sandbox ? 1 : 0;
        return static_cast<int32_t>(tr);
    } catch (...) {
        return static_cast<int32_t>(Trap::INVALID_OPCODE);
    }
}

class Arm64Emitter {
public:
    std::vector<uint32_t> code;

    size_t pos() const { return code.size(); }
    void emit(uint32_t insn) { code.push_back(insn); }

    // --- Basic ARM64 Encoders ---
    static constexpr uint32_t r(uint32_t reg) { return reg & 31U; }

    void mov_x(uint32_t rd, uint32_t rm) {
        // ORR Xd, XZR, Xm
        emit(0xAA0003E0U | (r(rm) << 16) | r(rd));
    }

    void mov_w(uint32_t rd, uint32_t rm) {
        // ORR Wd, WZR, Wm
        emit(0x2A0003E0U | (r(rm) << 16) | r(rd));
    }

    void movz_x(uint32_t rd, uint16_t imm16, uint32_t shift_hw = 0) {
        emit(0xD2800000U | ((shift_hw & 3U) << 21) | (static_cast<uint32_t>(imm16) << 5) | r(rd));
    }

    void movk_x(uint32_t rd, uint16_t imm16, uint32_t shift_hw) {
        emit(0xF2800000U | ((shift_hw & 3U) << 21) | (static_cast<uint32_t>(imm16) << 5) | r(rd));
    }

    void movz_w(uint32_t rd, uint16_t imm16, uint32_t shift_hw = 0) {
        emit(0x52800000U | ((shift_hw & 1U) << 21) | (static_cast<uint32_t>(imm16) << 5) | r(rd));
    }

    void movk_w(uint32_t rd, uint16_t imm16, uint32_t shift_hw) {
        emit(0x72800000U | ((shift_hw & 1U) << 21) | (static_cast<uint32_t>(imm16) << 5) | r(rd));
    }

    void load_imm32(uint32_t rd, int32_t val) {
        uint32_t u = static_cast<uint32_t>(val);
        uint16_t lo = static_cast<uint16_t>(u & 0xFFFFU);
        uint16_t hi = static_cast<uint16_t>((u >> 16) & 0xFFFFU);
        movz_w(rd, lo, 0);
        if (hi != 0) movk_w(rd, hi, 1);
    }

    void load_imm64(uint32_t rd, uint64_t val) {
        uint16_t w0 = static_cast<uint16_t>((val >> 0) & 0xFFFFU);
        uint16_t w1 = static_cast<uint16_t>((val >> 16) & 0xFFFFU);
        uint16_t w2 = static_cast<uint16_t>((val >> 32) & 0xFFFFU);
        uint16_t w3 = static_cast<uint16_t>((val >> 48) & 0xFFFFU);
        movz_x(rd, w0, 0);
        if (w1 != 0) movk_x(rd, w1, 1);
        if (w2 != 0) movk_x(rd, w2, 2);
        if (w3 != 0) movk_x(rd, w3, 3);
    }

    void sxtw(uint32_t xd, uint32_t wn) {
        // SBFM Xd, Xn, #0, #31
        emit(0x93407C00U | (r(wn) << 5) | r(xd));
    }

    void add_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit(0x8B000000U | (r(rm) << 16) | (r(rn) << 5) | r(rd));
    }

    void sub_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit(0xCB000000U | (r(rm) << 16) | (r(rn) << 5) | r(rd));
    }

    void add_x_imm(uint32_t rd, uint32_t rn, uint16_t imm12) {
        emit(0x91000000U | (static_cast<uint32_t>(imm12 & 0xFFFU) << 10) | (r(rn) << 5) | r(rd));
    }

    void sub_x_imm(uint32_t rd, uint32_t rn, uint16_t imm12) {
        emit(0xD1000000U | (static_cast<uint32_t>(imm12 & 0xFFFU) << 10) | (r(rn) << 5) | r(rd));
    }

    void add_w_imm(uint32_t rd, uint32_t rn, uint16_t imm12) {
        emit(0x11000000U | (static_cast<uint32_t>(imm12 & 0xFFFU) << 10) | (r(rn) << 5) | r(rd));
    }

    void sub_w_imm(uint32_t rd, uint32_t rn, uint16_t imm12) {
        emit(0x51000000U | (static_cast<uint32_t>(imm12 & 0xFFFU) << 10) | (r(rn) << 5) | r(rd));
    }

    void mul_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        // MADD Xd, Xn, Xm, XZR
        emit(0x9B007C00U | (r(rm) << 16) | (r(rn) << 5) | r(rd));
    }

    void smull(uint32_t xd, uint32_t wn, uint32_t wm) {
        // SMADDL Xd, Wn, Wm, XZR
        emit(0x9B207C00U | (r(wm) << 16) | (r(wn) << 5) | r(xd));
    }

    void sdiv_x(uint32_t rd, uint32_t rn, uint32_t rm) {
        emit(0x9AC00C00U | (r(rm) << 16) | (r(rn) << 5) | r(rd));
    }

    void neg_w(uint32_t rd, uint32_t rm) {
        // SUB Wd, WZR, Wm
        emit(0x4B0003E0U | (r(rm) << 16) | r(rd));
    }

    void neg_x(uint32_t rd, uint32_t rm) {
        // SUB Xd, XZR, Xm
        emit(0xCB0003E0U | (r(rm) << 16) | r(rd));
    }

    void cmp_x(uint32_t rn, uint32_t rm) {
        // SUBS XZR, Xn, Xm
        emit(0xEB00001FU | (r(rm) << 16) | (r(rn) << 5));
    }

    void cmp_w(uint32_t rn, uint32_t rm) {
        // SUBS WZR, Wn, Wm
        emit(0x6B00001FU | (r(rm) << 16) | (r(rn) << 5));
    }

    void cmp_x_imm(uint32_t rn, uint16_t imm12) {
        // SUBS XZR, Xn, #imm12
        emit(0xF100001FU | (static_cast<uint32_t>(imm12 & 0xFFFU) << 10) | (r(rn) << 5));
    }

    void cmp_w_imm(uint32_t rn, uint16_t imm12) {
        // SUBS WZR, Wn, #imm12
        emit(0x7100001FU | (static_cast<uint32_t>(imm12 & 0xFFFU) << 10) | (r(rn) << 5));
    }

    // ARM64 condition codes
    static constexpr uint32_t COND_EQ = 0x0;
    static constexpr uint32_t COND_NE = 0x1;
    static constexpr uint32_t COND_GE = 0xA;
    static constexpr uint32_t COND_LT = 0xB;
    static constexpr uint32_t COND_GT = 0xC;
    static constexpr uint32_t COND_LE = 0xD;

    void csel_x(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t cond) {
        emit(0x9A800000U | (r(rm) << 16) | ((cond & 0xFU) << 12) | (r(rn) << 5) | r(rd));
    }

    void csel_w(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t cond) {
        emit(0x1A800000U | (r(rm) << 16) | ((cond & 0xFU) << 12) | (r(rn) << 5) | r(rd));
    }

    void cneg_x(uint32_t rd, uint32_t rn, uint32_t cond) {
        // CSNEG Xd, Xn, Xn, invert(cond)
        emit(0xDA800400U | (r(rn) << 16) | (((cond ^ 1U) & 0xFU) << 12) | (r(rn) << 5) | r(rd));
    }

    void cset_w(uint32_t rd, uint32_t cond) {
        // CSINC Wd, WZR, WZR, invert(cond)
        emit(0x1A9F07E0U | (((cond ^ 1U) & 0xFU) << 12) | r(rd));
    }

    void csinv_w(uint32_t rd, uint32_t rn, uint32_t rm, uint32_t cond) {
        emit(0x5A800000U | (r(rm) << 16) | ((cond & 0xFU) << 12) | (r(rn) << 5) | r(rd));
    }

    // Load / Store unsigned offset
    void ldr_x(uint32_t rt, uint32_t rn, uint32_t byte_off) {
        emit(0xF9400000U | (((byte_off / 8U) & 0xFFFU) << 10) | (r(rn) << 5) | r(rt));
    }

    void str_x(uint32_t rt, uint32_t rn, uint32_t byte_off) {
        emit(0xF9000000U | (((byte_off / 8U) & 0xFFFU) << 10) | (r(rn) << 5) | r(rt));
    }

    void ldr_w(uint32_t rt, uint32_t rn, uint32_t byte_off) {
        emit(0xB9400000U | (((byte_off / 4U) & 0xFFFU) << 10) | (r(rn) << 5) | r(rt));
    }

    void str_w(uint32_t rt, uint32_t rn, uint32_t byte_off) {
        emit(0xB9000000U | (((byte_off / 4U) & 0xFFFU) << 10) | (r(rn) << 5) | r(rt));
    }

    void ldrb(uint32_t rt, uint32_t rn, uint32_t byte_off) {
        emit(0x39400000U | ((byte_off & 0xFFFU) << 10) | (r(rn) << 5) | r(rt));
    }

    void strb(uint32_t rt, uint32_t rn, uint32_t byte_off) {
        emit(0x39000000U | ((byte_off & 0xFFFU) << 10) | (r(rn) << 5) | r(rt));
    }

    void stp_x_pre(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t byte_off) {
        uint32_t imm7 = static_cast<uint32_t>((byte_off / 8) & 0x7F);
        emit(0xA9800000U | (imm7 << 15) | (r(rt2) << 10) | (r(rn) << 5) | r(rt1));
    }

    void stp_x(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t byte_off) {
        uint32_t imm7 = static_cast<uint32_t>((byte_off / 8) & 0x7F);
        emit(0xA9000000U | (imm7 << 15) | (r(rt2) << 10) | (r(rn) << 5) | r(rt1));
    }

    void ldp_x(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t byte_off) {
        uint32_t imm7 = static_cast<uint32_t>((byte_off / 8) & 0x7F);
        emit(0xA9400000U | (imm7 << 15) | (r(rt2) << 10) | (r(rn) << 5) | r(rt1));
    }

    void ldp_x_post(uint32_t rt1, uint32_t rt2, uint32_t rn, int32_t byte_off) {
        uint32_t imm7 = static_cast<uint32_t>((byte_off / 8) & 0x7F);
        emit(0xA8C00000U | (imm7 << 15) | (r(rt2) << 10) | (r(rn) << 5) | r(rt1));
    }

    void lsl_x_imm(uint32_t rd, uint32_t rn, uint32_t shift) {
        // UBFM Xd, Xn, #(64-shift), #(63-shift)
        uint32_t immr = (64U - shift) & 63U;
        uint32_t imms = (63U - shift) & 63U;
        emit(0xD3400000U | (immr << 16) | (imms << 10) | (r(rn) << 5) | r(rd));
    }

    // Branches (returns index in `code` to patch later; strict signed range checks prevent silent truncation)
    static void check_signed_range(int64_t val, int bits, const char* op_name) {
        int64_t lo = -(int64_t{1} << (bits - 1));
        int64_t hi = (int64_t{1} << (bits - 1)) - 1;
        if (val < lo || val > hi) {
            throw std::out_of_range(std::string("tit_jit: ") + op_name + " displacement out of range");
        }
    }

    size_t b_placeholder() {
        size_t idx = code.size();
        emit(0x14000000U);
        return idx;
    }

    void patch_b(size_t idx, size_t target_idx) {
        int64_t diff = static_cast<int64_t>(target_idx) - static_cast<int64_t>(idx);
        check_signed_range(diff, 26, "B");
        code[idx] = 0x14000000U | (static_cast<uint32_t>(diff) & 0x03FFFFFFU);
    }

    size_t b_cond_placeholder(uint32_t cond) {
        size_t idx = code.size();
        emit(0x54000000U | (cond & 0xFU));
        return idx;
    }

    void patch_b_cond(size_t idx, size_t target_idx) {
        int64_t diff = static_cast<int64_t>(target_idx) - static_cast<int64_t>(idx);
        check_signed_range(diff, 19, "B.cond");
        code[idx] = (code[idx] & 0xFF00001FU) | ((static_cast<uint32_t>(diff) & 0x7FFFFU) << 5);
    }

    size_t cbz_x_placeholder(uint32_t rt) {
        size_t idx = code.size();
        emit(0xB4000000U | r(rt));
        return idx;
    }

    size_t cbnz_w_placeholder(uint32_t rt) {
        size_t idx = code.size();
        emit(0x35000000U | r(rt));
        return idx;
    }

    size_t cbz_w_placeholder(uint32_t rt) {
        size_t idx = code.size();
        emit(0x34000000U | r(rt));
        return idx;
    }

    void patch_cbz(size_t idx, size_t target_idx) {
        int64_t diff = static_cast<int64_t>(target_idx) - static_cast<int64_t>(idx);
        check_signed_range(diff, 19, "CBZ/CBNZ");
        code[idx] = (code[idx] & 0xFF00001FU) | ((static_cast<uint32_t>(diff) & 0x7FFFFU) << 5);
    }

    // TBZ Wt, #bit, rel14
    size_t tbz_w_placeholder(uint32_t rt, uint32_t bit) {
        size_t idx = code.size();
        emit(0x36000000U | ((bit & 31U) << 19) | r(rt));
        return idx;
    }

    void patch_tbz(size_t idx, size_t target_idx) {
        int64_t diff = static_cast<int64_t>(target_idx) - static_cast<int64_t>(idx);
        check_signed_range(diff, 14, "TBZ");
        code[idx] = (code[idx] & 0xFFF8001FU) | ((static_cast<uint32_t>(diff) & 0x3FFFU) << 5);
    }

    // ADR Xd, rel21 (byte offset)
    size_t adr_placeholder(uint32_t rd) {
        size_t idx = code.size();
        emit(0x10000000U | r(rd));
        return idx;
    }

    void patch_adr(size_t idx, size_t target_idx) {
        int64_t byte_diff = (static_cast<int64_t>(target_idx) - static_cast<int64_t>(idx)) * 4;
        check_signed_range(byte_diff, 21, "ADR");
        uint32_t u = static_cast<uint32_t>(byte_diff);
        uint32_t immlo = u & 3U;
        uint32_t immhi = (u >> 2) & 0x7FFFFU;
        code[idx] = 0x10000000U | (immlo << 29) | (immhi << 5) | (code[idx] & 31U);
    }

    void blr(uint32_t rn) {
        emit(0xD63F0000U | (r(rn) << 5));
    }

    void br(uint32_t rn) {
        emit(0xD61F0000U | (r(rn) << 5));
    }

    void ret() {
        emit(0xD65F03C0U);
    }
};

// Move-only RAII executable code page (Apple Silicon MAP_JIT W^X)
class CompiledCode {
public:
    using EntryFn = void (*)(JitRuntimeCtx*);

    CompiledCode() = default;
    ~CompiledCode() { release(); }

    CompiledCode(const CompiledCode&) = delete;
    CompiledCode& operator=(const CompiledCode&) = delete;

    CompiledCode(CompiledCode&& o) noexcept
        : mem_(o.mem_), size_(o.size_), insn_count_(o.insn_count_) {
        o.mem_ = nullptr;
        o.size_ = 0;
        o.insn_count_ = 0;
    }

    CompiledCode& operator=(CompiledCode&& o) noexcept {
        if (this != &o) {
            release();
            mem_ = o.mem_;
            size_ = o.size_;
            insn_count_ = o.insn_count_;
            o.mem_ = nullptr;
            o.size_ = 0;
            o.insn_count_ = 0;
        }
        return *this;
    }

    static CompiledCode materialize(const std::vector<uint32_t>& words) {
        if (words.empty()) {
            throw std::runtime_error("tit_jit: cannot materialize empty code buffer");
        }
        size_t bytes = words.size() * sizeof(uint32_t);
        size_t page_sz = 16384U;  // Apple Silicon 16 KiB page
        size_t alloc_sz = ((bytes + page_sz - 1U) / page_sz) * page_sz;
        void* ptr = mmap(nullptr, alloc_sz, PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
        if (ptr == MAP_FAILED) {
            throw std::runtime_error("tit_jit: mmap(MAP_JIT) failed");
        }
        pthread_jit_write_protect_np(0);
        std::memcpy(ptr, words.data(), bytes);
        pthread_jit_write_protect_np(1);
        sys_icache_invalidate(ptr, bytes);

        CompiledCode cc;
        cc.mem_ = ptr;
        cc.size_ = alloc_sz;
        cc.insn_count_ = words.size();
        return cc;
    }

    void invoke(JitRuntimeCtx* ctx) const {
        auto fn = reinterpret_cast<EntryFn>(mem_);
        fn(ctx);
    }

    bool valid() const { return mem_ != nullptr; }
    size_t native_bytes() const { return insn_count_ * sizeof(uint32_t); }
    size_t mapped_bytes() const { return size_; }
    size_t native_insns() const { return insn_count_; }

private:
    void release() {
        if (mem_) {
            munmap(mem_, size_);
            mem_ = nullptr;
            size_ = 0;
            insn_count_ = 0;
        }
    }

    void* mem_ = nullptr;
    size_t size_ = 0;
    size_t insn_count_ = 0;
};

class TitJitArm64 {
public:
    // Compile a sequence of TiT instructions into native Apple Silicon ARM64 machine code.
    // `allow_phase_shelf`: true for flat Program, false for 3-Phase Wave rail.
    static CompiledCode compile_code(const std::vector<Inst>& code_vec, bool allow_phase_shelf) {
        Arm64Emitter e;

        constexpr uint32_t X_CTX   = 19;
        constexpr uint32_t X_STEPS = 9;
        constexpr uint32_t X_WMAX  = 10;
        constexpr uint32_t X_WMIN  = 11;
        auto treg = [](uint8_t idx) -> uint32_t { return 20U + static_cast<uint32_t>(idx); };

        // --- Prologue: save x19..x30 (96 bytes = 12 * 8) ---
        e.stp_x_pre(29, 30, 31, -96);
        e.stp_x(19, 20, 31, 16);
        e.stp_x(21, 22, 31, 32);
        e.stp_x(23, 24, 31, 48);
        e.stp_x(25, 26, 31, 64);
        e.stp_x(27, 28, 31, 80);
        e.add_x_imm(29, 31, 0);  // mov x29, sp
        e.mov_x(X_CTX, 0);  // x19 = ctx

        // Load steps_left, WORD_MAX, WORD_MIN
        e.ldr_x(X_STEPS, X_CTX, offsetof(JitRuntimeCtx, steps_left));
        e.load_imm64(X_WMAX, static_cast<uint64_t>(static_cast<int64_t>(WORD_MAX)));
        e.load_imm64(X_WMIN, static_cast<uint64_t>(static_cast<int64_t>(WORD_MIN)));

        // Load vm->regs[0..8] into w20..w28
        auto emit_load_regs = [&]() {
            e.ldr_x(0, X_CTX, offsetof(JitRuntimeCtx, regs_base));
            for (uint8_t i = 0; i < NUM_REGS; ++i) {
                e.ldr_w(treg(i), 0, static_cast<uint32_t>(i * 4U));
            }
        };
        auto emit_store_regs = [&]() {
            e.ldr_x(0, X_CTX, offsetof(JitRuntimeCtx, regs_base));
            for (uint8_t i = 0; i < NUM_REGS; ++i) {
                e.str_w(treg(i), 0, static_cast<uint32_t>(i * 4U));
            }
        };
        auto emit_clamp_x0 = [&]() {
            e.cmp_x(0, X_WMAX);
            e.csel_x(0, X_WMAX, 0, Arm64Emitter::COND_GT);
            e.cmp_x(0, X_WMIN);
            e.csel_x(0, X_WMIN, 0, Arm64Emitter::COND_LT);
        };

        emit_load_regs();

        // Patch lists for epilogues and branches
        struct Patch {
            enum Kind { B, B_COND, CBZ, TBZ, ADR };
            Kind kind;
            size_t site;
            int32_t target_pc;  // >=0: inst pc; -1: halt; -2: fallthrough; -3..: trap
            Trap trap_val = Trap::NONE;
        };
        std::vector<Patch> patches;
        std::vector<size_t> pc_offsets(code_vec.size(), 0);

        auto emit_trap_jump = [&](Trap tr) {
            e.load_imm32(0, static_cast<int32_t>(tr));
            size_t site = e.b_placeholder();
            patches.push_back(Patch{Patch::B, site, -3, tr});
        };

        auto emit_cond_trap = [&](uint32_t cond, Trap tr) {
            size_t skip = e.b_cond_placeholder(cond ^ 1U);
            emit_trap_jump(tr);
            e.patch_b_cond(skip, e.pos());
        };

        // Helper for branch target (pc)
        auto emit_branch_to_pc = [&](int32_t target) {
            if (target < 0) {
                // Both flat and wave check steps_left before trapping PC_OUT_OF_BOUNDS on next iteration
                size_t site = e.b_placeholder();
                patches.push_back(Patch{Patch::B, site, -5, Trap::PC_OUT_OF_BOUNDS});
            } else if (target >= static_cast<int32_t>(code_vec.size())) {
                if (allow_phase_shelf) {
                    size_t site = e.b_placeholder();
                    patches.push_back(Patch{Patch::B, site, -5, Trap::PC_OUT_OF_BOUNDS});
                } else {
                    size_t site = e.b_placeholder();
                    patches.push_back(Patch{Patch::B, site, -2, Trap::NONE});
                }
            } else {
                size_t site = e.b_placeholder();
                patches.push_back(Patch{Patch::B, site, target, Trap::NONE});
            }
        };

        // Handle empty program: flat Program traps PC_OUT_OF_BOUNDS when max_steps > 0
        if (code_vec.empty()) {
            if (allow_phase_shelf) {
                size_t z = e.cbz_x_placeholder(X_STEPS);
                patches.push_back(Patch{Patch::CBZ, z, -4, Trap::STEP_LIMIT_EXCEEDED});
                emit_trap_jump(Trap::PC_OUT_OF_BOUNDS);
            } else {
                size_t site = e.b_placeholder();
                patches.push_back(Patch{Patch::B, site, -2, Trap::NONE});
            }
        }

        const int32_t code_len = static_cast<int32_t>(code_vec.size());
        for (int32_t pc = 0; pc < code_len; ++pc) {
            pc_offsets[static_cast<size_t>(pc)] = e.pos();
            const Inst& ins = code_vec[static_cast<size_t>(pc)];

            // Step limit check BEFORE executing instruction
            size_t sl_site = e.cbz_x_placeholder(X_STEPS);
            patches.push_back(Patch{Patch::CBZ, sl_site, -4, Trap::STEP_LIMIT_EXCEEDED});

            // Pure Base-3 byte guard BEFORE incrementing steps (matches TritVM::run)
            if (ins.op > TRYTE_MAX_BYTE || ins.a > TRYTE_MAX_BYTE || ins.b > TRYTE_MAX_BYTE ||
                ins.c > TRYTE_MAX_BYTE || ins.d > TRYTE_MAX_BYTE || ins.e > TRYTE_MAX_BYTE) {
                emit_trap_jump(Trap::BAD_BASE3_BYTE);
                continue;
            }

            // Consume 1 step
            e.sub_x_imm(X_STEPS, X_STEPS, 1);

            switch (static_cast<Op>(ins.op)) {
                case Op::HALT: {
                    size_t site = e.b_placeholder();
                    patches.push_back(Patch{Patch::B, site, -1, Trap::NONE});
                    break;
                }

                case Op::LDI: {
                    if (ins.a >= NUM_REGS) { emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break; }
                    int32_t val = decode_word_bytes(ins.b, ins.c, ins.d);
                    e.load_imm32(treg(ins.a), val);
                    break;
                }

                case Op::MOV: {
                    if (ins.a >= NUM_REGS || ins.b >= NUM_REGS) { emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break; }
                    if (ins.a != ins.b) e.mov_w(treg(ins.a), treg(ins.b));
                    break;
                }

                case Op::TADD: {
                    if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    e.sxtw(0, treg(ins.b));
                    e.sxtw(1, treg(ins.c));
                    e.add_x(0, 0, 1);
                    emit_clamp_x0();
                    e.mov_w(treg(ins.a), 0);
                    break;
                }

                case Op::TSUB: {
                    if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    e.sxtw(0, treg(ins.b));
                    e.sxtw(1, treg(ins.c));
                    e.sub_x(0, 0, 1);
                    emit_clamp_x0();
                    e.mov_w(treg(ins.a), 0);
                    break;
                }

                case Op::TMUL: {
                    if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    e.smull(0, treg(ins.b), treg(ins.c));
                    emit_clamp_x0();
                    e.mov_w(treg(ins.a), 0);
                    break;
                }

                case Op::TNOT: {
                    if (ins.a >= NUM_REGS || ins.b >= NUM_REGS) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    e.sxtw(0, treg(ins.b));
                    emit_clamp_x0();
                    e.neg_w(treg(ins.a), 0);
                    break;
                }

                case Op::TCMP: {
                    if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    // (b < c) ? -1 : ((b > c) ? 1 : 0)
                    e.cmp_w(treg(ins.b), treg(ins.c));
                    e.cset_w(0, Arm64Emitter::COND_GT);
                    e.csinv_w(treg(ins.a), 0, 31, Arm64Emitter::COND_GE);
                    break;
                }

                case Op::TSIGN: {
                    if (ins.a >= NUM_REGS || ins.b >= NUM_REGS) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    e.cmp_w_imm(treg(ins.b), 0);
                    e.cset_w(0, Arm64Emitter::COND_GT);
                    e.csinv_w(treg(ins.a), 0, 31, Arm64Emitter::COND_GE);
                    break;
                }

                case Op::TABS: {
                    if (ins.a >= NUM_REGS || ins.b >= NUM_REGS) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    e.sxtw(0, treg(ins.b));
                    e.cmp_x_imm(0, 0);
                    e.cneg_x(0, 0, Arm64Emitter::COND_LT);
                    emit_clamp_x0();
                    e.mov_w(treg(ins.a), 0);
                    break;
                }

                case Op::TCLAMP: {
                    if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    // lo = min(b, c), hi = max(b, c), a = clamp(a, lo, hi)
                    e.cmp_w(treg(ins.b), treg(ins.c));
                    e.csel_w(0, treg(ins.c), treg(ins.b), Arm64Emitter::COND_GT);  // w0 = lo
                    e.csel_w(1, treg(ins.b), treg(ins.c), Arm64Emitter::COND_GT);  // w1 = hi
                    e.mov_w(2, treg(ins.a));
                    e.cmp_w(2, 0);
                    e.csel_w(2, 0, 2, Arm64Emitter::COND_LT);
                    e.cmp_w(2, 1);
                    e.csel_w(treg(ins.a), 1, 2, Arm64Emitter::COND_GT);
                    break;
                }

                case Op::TFMUL: {
                    static_assert(FIXED_SCALE >= 0 && FIXED_SCALE <= 0xFFFF, "FIXED_SCALE must fit in movz imm16");
                    if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    e.smull(0, treg(ins.b), treg(ins.c));
                    e.movz_x(1, static_cast<uint16_t>(FIXED_SCALE), 0);
                    e.sdiv_x(0, 0, 1);
                    emit_clamp_x0();
                    e.mov_w(treg(ins.a), 0);
                    break;
                }

                case Op::TFDIV: {
                    static_assert(FIXED_SCALE >= 0 && FIXED_SCALE <= 0xFFFF, "FIXED_SCALE must fit in movz imm16");
                    if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    size_t nz = e.cbnz_w_placeholder(treg(ins.c));
                    emit_trap_jump(Trap::DIV_BY_ZERO);
                    e.patch_cbz(nz, e.pos());
                    e.sxtw(0, treg(ins.b));
                    e.movz_x(1, static_cast<uint16_t>(FIXED_SCALE), 0);
                    e.mul_x(0, 0, 1);
                    e.sxtw(2, treg(ins.c));
                    e.sdiv_x(0, 0, 2);
                    emit_clamp_x0();
                    e.mov_w(treg(ins.a), 0);
                    break;
                }

                case Op::DRIFT_WATCH: {
                    // Check GEAR_6D (bit 1) before register bounds (matches TritVM::exec_step order)
                    e.ldrb(0, X_CTX, offsetof(JitRuntimeCtx, gear_mask));
                    size_t gear_zero = e.tbz_w_placeholder(0, 1);  // jump to trap if GEAR_6D bit == 0
                    size_t gear_ok = e.b_placeholder();
                    e.patch_tbz(gear_zero, e.pos());
                    emit_trap_jump(Trap::UNENGAGED_GEAR);
                    e.patch_b(gear_ok, e.pos());

                    if (ins.a >= NUM_REGS || ins.b >= NUM_REGS || ins.c >= NUM_REGS) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    e.sxtw(0, treg(ins.b));
                    e.cmp_x_imm(0, 0);
                    e.cneg_x(0, 0, Arm64Emitter::COND_LT);  // x0 = abs(b)
                    e.sxtw(1, treg(ins.c));
                    e.cmp_x_imm(1, 0);
                    e.cneg_x(1, 1, Arm64Emitter::COND_LT);  // x1 = abs(c)
                    // (dv > th) ? -1 : ((dv == th) ? 0 : 1)
                    e.cmp_x(0, 1);
                    e.cset_w(2, Arm64Emitter::COND_LT);     // 1 if dv < th else 0
                    e.csinv_w(treg(ins.a), 2, 31, Arm64Emitter::COND_LE);  // -1 if dv > th else w2
                    break;
                }

                case Op::CONTRACT_CHK: {
                    if (ins.a >= NUM_REGS) { emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break; }
                    e.cmp_w_imm(treg(ins.a), 0);
                    emit_cond_trap(Arm64Emitter::COND_LE, Trap::CONTRACT_VIOLATION);
                    break;
                }

                case Op::SOVEREIGN_GATE: {
                    if (ins.a >= NUM_REGS || ins.b >= NUM_REGS) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    // if (regs[a] != 0 && (!human_approved || regs[b] != 1)) trap
                    size_t skip = e.cbz_w_placeholder(treg(ins.a));
                    e.ldrb(0, X_CTX, offsetof(JitRuntimeCtx, human_approved));
                    size_t not_app = e.cbz_w_placeholder(0);
                    e.cmp_w_imm(treg(ins.b), 1);
                    size_t ok_br = e.b_cond_placeholder(Arm64Emitter::COND_EQ);
                    e.patch_cbz(not_app, e.pos());
                    emit_trap_jump(Trap::SOVEREIGNTY_VETO);
                    e.patch_cbz(skip, e.pos());
                    e.patch_b_cond(ok_br, e.pos());
                    break;
                }

                case Op::BR3: {
                    if (ins.a >= NUM_REGS) { emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break; }
                    int32_t t_neg  = pc + decode_tryte(ins.b);
                    int32_t t_zero = pc + decode_tryte(ins.c);
                    int32_t t_pos  = pc + decode_tryte(ins.d);
                    e.cmp_w_imm(treg(ins.a), 0);
                    size_t br_lt = e.b_cond_placeholder(Arm64Emitter::COND_LT);
                    size_t br_eq = e.b_cond_placeholder(Arm64Emitter::COND_EQ);
                    // positive path
                    emit_branch_to_pc(t_pos);
                    // negative path
                    e.patch_b_cond(br_lt, e.pos());
                    emit_branch_to_pc(t_neg);
                    // zero path
                    e.patch_b_cond(br_eq, e.pos());
                    emit_branch_to_pc(t_zero);
                    break;
                }

                case Op::JMP: {
                    int32_t target = pc + decode_tryte(ins.a);
                    emit_branch_to_pc(target);
                    break;
                }

                case Op::SHELF: {
                    if (!allow_phase_shelf) { emit_trap_jump(Trap::INVALID_OPCODE); break; }
                    if (ins.b > MAX_TOWER_ID) { emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break; }
                    e.movz_w(0, ins.a, 0);
                    e.strb(0, X_CTX, offsetof(JitRuntimeCtx, shelf));
                    e.movz_w(1, ins.b, 0);
                    e.strb(1, X_CTX, offsetof(JitRuntimeCtx, tower_id));
                    break;
                }

                case Op::PHASE: {
                    if (!allow_phase_shelf) { emit_trap_jump(Trap::INVALID_OPCODE); break; }
                    if (ins.a > 2) { emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break; }
                    e.ldrb(0, X_CTX, offsetof(JitRuntimeCtx, phase));
                    e.cmp_w_imm(0, ins.a);
                    // if ins.a < phase (i.e., phase > ins.a) -> PRIVILEGE_ESCALATION
                    emit_cond_trap(Arm64Emitter::COND_GT, Trap::PRIVILEGE_ESCALATION);
                    // if call_sp != 0 -> PHASE_VIOLATION
                    e.ldr_w(1, X_CTX, offsetof(JitRuntimeCtx, call_sp));
                    e.cmp_w_imm(1, 0);
                    emit_cond_trap(Arm64Emitter::COND_NE, Trap::PHASE_VIOLATION);
                    // if ins.a > phase (i.e., phase < ins.a): hardware register wipe t0..t8 = 0
                    e.cmp_w_imm(0, ins.a);
                    size_t same_ph = e.b_cond_placeholder(Arm64Emitter::COND_EQ);
                    for (uint8_t k = 0; k < NUM_REGS; ++k) {
                        e.mov_w(treg(k), 31);  // WZR
                    }
                    e.movz_w(2, ins.a, 0);
                    e.strb(2, X_CTX, offsetof(JitRuntimeCtx, phase));
                    e.patch_b_cond(same_ph, e.pos());
                    break;
                }

                case Op::LOAD: {
                    if (ins.a >= NUM_REGS || ins.b > 2 || ins.c >= BANK_SIZE) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    // if ins.b < phase (i.e., phase > ins.b) -> PHASE_VIOLATION
                    e.ldrb(0, X_CTX, offsetof(JitRuntimeCtx, phase));
                    e.cmp_w_imm(0, ins.b);
                    emit_cond_trap(Arm64Emitter::COND_GT, Trap::PHASE_VIOLATION);
                    // Direct M4 memory load from ctx->mem_base[(ins.b * 243 + ins.c)]
                    uint32_t byte_off = (static_cast<uint32_t>(ins.b) * BANK_SIZE + ins.c) * 4U;
                    e.ldr_x(1, X_CTX, offsetof(JitRuntimeCtx, mem_base));
                    e.ldr_w(treg(ins.a), 1, byte_off);
                    break;
                }

                case Op::STORE: {
                    if (ins.a > 2 || ins.b >= BANK_SIZE || ins.c >= NUM_REGS) {
                        emit_trap_jump(Trap::INVALID_REG_OR_ADDR); break;
                    }
                    if (ins.a == 0) {
                        e.ldrb(0, X_CTX, offsetof(JitRuntimeCtx, in_whatif_sandbox));
                        e.cmp_w_imm(0, 0);
                        emit_cond_trap(Arm64Emitter::COND_NE, Trap::WHATIF_MUTATION);
                    }
                    e.ldrb(0, X_CTX, offsetof(JitRuntimeCtx, phase));
                    e.cmp_w_imm(0, ins.a);
                    emit_cond_trap(Arm64Emitter::COND_GT, Trap::PHASE_VIOLATION);
                    uint32_t byte_off = (static_cast<uint32_t>(ins.a) * BANK_SIZE + ins.b) * 4U;
                    e.ldr_x(1, X_CTX, offsetof(JitRuntimeCtx, mem_base));
                    e.str_w(treg(ins.c), 1, byte_off);
                    break;
                }

                case Op::CALL: {
                    int32_t target = pc + decode_tryte(ins.a);
                    // Check stack overflow first (matches TritVM::exec_step)
                    e.ldr_w(0, X_CTX, offsetof(JitRuntimeCtx, call_sp));
                    e.cmp_w_imm(0, MAX_CALL_DEPTH);
                    emit_cond_trap(Arm64Emitter::COND_GE, Trap::STACK_OVERFLOW);
                    if (target < 0 || target >= code_len) {
                        emit_trap_jump(Trap::PC_OUT_OF_BOUNDS);
                        break;
                    }
                    // Compute frame address: &ctx->call_stack[call_sp] (sizeof(JitCallFrame) == 16)
                    e.sxtw(1, 0);
                    e.lsl_x_imm(1, 1, 4);  // * 16
                    e.add_x_imm(2, X_CTX, static_cast<uint16_t>(offsetof(JitRuntimeCtx, call_stack)));
                    e.add_x(2, 2, 1);
                    // Store return native address (pc + 1, or fallthrough/oob if pc+1 == code_len)
                    size_t adr_site = e.adr_placeholder(3);
                    int32_t ret_target = (pc + 1 < code_len) ? (pc + 1) : (allow_phase_shelf ? -5 : -2);
                    patches.push_back(Patch{Patch::ADR, adr_site, ret_target, Trap::NONE});
                    e.str_x(3, 2, offsetof(JitCallFrame, ret_addr));
                    e.ldrb(4, X_CTX, offsetof(JitRuntimeCtx, phase));
                    e.strb(4, 2, offsetof(JitCallFrame, phase));
                    e.add_w_imm(0, 0, 1);
                    e.str_w(0, X_CTX, offsetof(JitRuntimeCtx, call_sp));
                    // Jump directly to target native address
                    size_t br_site = e.b_placeholder();
                    patches.push_back(Patch{Patch::B, br_site, target, Trap::NONE});
                    break;
                }

                case Op::RET: {
                    e.ldr_w(0, X_CTX, offsetof(JitRuntimeCtx, call_sp));
                    e.cmp_w_imm(0, 0);
                    emit_cond_trap(Arm64Emitter::COND_LE, Trap::STACK_UNDERFLOW);
                    e.sub_w_imm(0, 0, 1);
                    e.str_w(0, X_CTX, offsetof(JitRuntimeCtx, call_sp));
                    e.sxtw(1, 0);
                    e.lsl_x_imm(1, 1, 4);  // * 16
                    e.add_x_imm(2, X_CTX, static_cast<uint16_t>(offsetof(JitRuntimeCtx, call_stack)));
                    e.add_x(2, 2, 1);
                    e.ldrb(3, 2, offsetof(JitCallFrame, phase));
                    e.ldrb(4, X_CTX, offsetof(JitRuntimeCtx, phase));
                    e.cmp_w(3, 4);
                    emit_cond_trap(Arm64Emitter::COND_NE, Trap::PHASE_VIOLATION);
                    e.ldr_x(5, 2, offsetof(JitCallFrame, ret_addr));
                    e.br(5);
                    break;
                }

                // Complex / IO / 9D / 30-trit ops -> direct native call to C++ helper
                case Op::TMIN:
                case Op::TMAX:
                case Op::TROT:
                case Op::AIRLOCK_IN:
                case Op::AIRLOCK_OUT:
                case Op::ONION_STEP:
                case Op::MOLT_GUARD:
                case Op::CAUSE_LINK:
                case Op::CAUSE_RIPPLE:
                case Op::WHATIF_FORK:
                case Op::TADD30:
                case Op::TSUB30:
                case Op::TMUL30: {
                    emit_store_regs();
                    e.str_x(X_STEPS, X_CTX, offsetof(JitRuntimeCtx, steps_left));
                    uint64_t packed = static_cast<uint64_t>(ins.op) |
                                      (static_cast<uint64_t>(ins.a) << 8) |
                                      (static_cast<uint64_t>(ins.b) << 16) |
                                      (static_cast<uint64_t>(ins.c) << 24) |
                                      (static_cast<uint64_t>(ins.d) << 32) |
                                      (static_cast<uint64_t>(ins.e) << 40);
                    e.mov_x(0, X_CTX);
                    e.load_imm64(1, packed);
                    e.ldr_x(15, X_CTX, offsetof(JitRuntimeCtx, helper_exec));
                    e.blr(15);
                    // Preserve return trap code in w12 while reloading regs & constants
                    e.mov_w(12, 0);
                    emit_load_regs();
                    e.ldr_x(X_STEPS, X_CTX, offsetof(JitRuntimeCtx, steps_left));
                    e.load_imm64(X_WMAX, static_cast<uint64_t>(static_cast<int64_t>(WORD_MAX)));
                    e.load_imm64(X_WMIN, static_cast<uint64_t>(static_cast<int64_t>(WORD_MIN)));
                    size_t ok_br = e.cbz_w_placeholder(12);
                    e.mov_w(0, 12);
                    size_t tr_br = e.b_placeholder();
                    patches.push_back(Patch{Patch::B, tr_br, -3, Trap::NONE});
                    e.patch_cbz(ok_br, e.pos());
                    break;
                }

                default: {
                    emit_trap_jump(Trap::INVALID_OPCODE);
                    break;
                }
            }
        }

        // Fallthrough past last instruction:
        // - Wave rail: normal end of rail
        // - Flat Program: next loop iteration sees pc == code_len -> check steps_left then PC_OUT_OF_BOUNDS
        size_t oob_after_end_pos = 0;
        if (!allow_phase_shelf) {
            size_t to_fall = e.b_placeholder();
            patches.push_back(Patch{Patch::B, to_fall, -2, Trap::NONE});
        }
        oob_after_end_pos = e.pos();
        {
            size_t sl_end = e.cbz_x_placeholder(X_STEPS);
            patches.push_back(Patch{Patch::CBZ, sl_end, -4, Trap::STEP_LIMIT_EXCEEDED});
            emit_trap_jump(Trap::PC_OUT_OF_BOUNDS);
        }

        // --- Epilogue: Normal Fallthrough (Wave rail end) ---
        size_t epilogue_fallthrough = e.pos();
        e.movz_w(0, 0, 0);
        e.strb(0, X_CTX, offsetof(JitRuntimeCtx, halted));
        e.str_w(0, X_CTX, offsetof(JitRuntimeCtx, trap_code));
        size_t to_common1 = e.b_placeholder();

        // --- Epilogue: Clean HALT ---
        size_t epilogue_halt = e.pos();
        e.movz_w(0, 1, 0);
        e.strb(0, X_CTX, offsetof(JitRuntimeCtx, halted));
        e.movz_w(0, 0, 0);
        e.str_w(0, X_CTX, offsetof(JitRuntimeCtx, trap_code));
        size_t to_common2 = e.b_placeholder();

        // --- Epilogue: STEP_LIMIT_EXCEEDED ---
        size_t epilogue_step_limit = e.pos();
        e.load_imm32(0, static_cast<int32_t>(Trap::STEP_LIMIT_EXCEEDED));
        // fall into epilogue_trap

        // --- Epilogue: Trap (w0 = Trap code) ---
        size_t epilogue_trap = e.pos();
        e.str_w(0, X_CTX, offsetof(JitRuntimeCtx, trap_code));
        e.movz_w(1, 0, 0);
        e.strb(1, X_CTX, offsetof(JitRuntimeCtx, halted));

        // --- Common Epilogue: store steps_left & regs[0..8], restore callee-saved ---
        size_t epilogue_common = e.pos();
        e.patch_b(to_common1, epilogue_common);
        e.patch_b(to_common2, epilogue_common);
        e.str_x(X_STEPS, X_CTX, offsetof(JitRuntimeCtx, steps_left));
        emit_store_regs();

        e.ldp_x(27, 28, 31, 80);
        e.ldp_x(25, 26, 31, 64);
        e.ldp_x(23, 24, 31, 48);
        e.ldp_x(21, 22, 31, 32);
        e.ldp_x(19, 20, 31, 16);
        e.ldp_x_post(29, 30, 31, 96);
        e.ret();

        // --- Resolve all branch & ADR patches ---
        auto resolve_target = [&](int32_t target_pc) -> size_t {
            if (target_pc >= 0) return pc_offsets[static_cast<size_t>(target_pc)];
            if (target_pc == -1) return epilogue_halt;
            if (target_pc == -2) return epilogue_fallthrough;
            if (target_pc == -3) return epilogue_trap;
            if (target_pc == -4) return epilogue_step_limit;
            if (target_pc == -5) return oob_after_end_pos;
            return epilogue_trap;
        };

        for (const auto& p : patches) {
            size_t tgt = resolve_target(p.target_pc);
            switch (p.kind) {
                case Patch::B:      e.patch_b(p.site, tgt); break;
                case Patch::B_COND: e.patch_b_cond(p.site, tgt); break;
                case Patch::CBZ:    e.patch_cbz(p.site, tgt); break;
                case Patch::TBZ:    e.patch_tbz(p.site, tgt); break;
                case Patch::ADR:    e.patch_adr(p.site, tgt); break;
            }
        }

        return CompiledCode::materialize(e.code);
    }

    // Execute a pre-compiled flat Program (100% drop-in equivalent to TritVM::run)
    static RunResult run_compiled_program(
        TritVM& vm,
        const CompiledCode& cc,
        uint8_t default_shelf = 0,
        uint8_t default_tower = 0,
        uint64_t max_steps = 1000000) {
        vm.reset();
        vm.shelf = default_shelf;
        vm.tower_id = default_tower;

        JitRuntimeCtx ctx;
        ctx.vm = &vm;
        ctx.regs_base = vm.regs.data();
        ctx.mem_base = &vm.mem[0][0];
        ctx.steps_left = max_steps;
        ctx.trap_code = 0;
        ctx.call_sp = 0;
        ctx.phase = vm.phase;
        ctx.shelf = vm.shelf;
        ctx.tower_id = vm.tower_id;
        ctx.gear_mask = vm.gear_mask;
        ctx.human_approved = vm.human_approved ? 1 : 0;
        ctx.in_whatif_sandbox = vm.in_whatif_sandbox ? 1 : 0;
        ctx.halted = 0;
        ctx.helper_exec = reinterpret_cast<void*>(&tit_jit_helper_exec);

        cc.invoke(&ctx);

        vm.phase = ctx.phase;
        vm.shelf = ctx.shelf;
        vm.tower_id = ctx.tower_id;

        RunResult res{};
        res.steps = max_steps - ctx.steps_left;
        Trap tr = static_cast<Trap>(ctx.trap_code);
        if (tr != Trap::NONE || !ctx.halted) {
            vm.status = -1;
            res.halted_cleanly = false;
            res.trap = (tr != Trap::NONE) ? tr : Trap::PC_OUT_OF_BOUNDS;
            res.status_trit = -1;
            res.final_phase = vm.phase;
            res.final_shelf = vm.shelf;
            res.final_tower = vm.tower_id;
            res.t0 = vm.regs[0];
            vm.public_outputs.clear();
            res.public_outputs.clear();
            return res;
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

    static RunResult run_program(TritVM& vm, const Program& prog, uint64_t max_steps = 1000000) {
        CompiledCode cc = compile_code(prog.code, true);
        return run_compiled_program(vm, cc, prog.default_shelf, prog.default_tower, max_steps);
    }

    // Pre-compiled 3-Phase Shelf (0° Guard, 120° Core, 240° Public)
    struct CompiledShelf {
        uint8_t shelf_f = 0;
        uint8_t tower_id = 0;
        std::array<CompiledCode, 3> rails;
        std::array<bool, 3> has_rail = {false, false, false};

        size_t mapped_bytes() const {
            return rails[0].mapped_bytes() + rails[1].mapped_bytes() + rails[2].mapped_bytes();
        }
    };

    static CompiledShelf compile_shelf(const ShelfWave& sh, uint8_t phase_mask = MASK_ALL_3P) {
        CompiledShelf cs;
        cs.shelf_f = sh.shelf_f;
        cs.tower_id = sh.tower_id;
        for (int ph = 0; ph < 3; ++ph) {
            if ((phase_mask & (1u << ph)) == 0) continue;
            if (sh.rails[static_cast<size_t>(ph)].empty()) continue;
            cs.rails[static_cast<size_t>(ph)] = compile_code(sh.rails[static_cast<size_t>(ph)], false);
            cs.has_rail[static_cast<size_t>(ph)] = true;
        }
        return cs;
    }

    // Execute a pre-compiled 3-Phase Shelf (100% drop-in equivalent to run_wave_shelf_ptr)
    static RunResult run_compiled_shelf(
        TritVM& vm,
        const CompiledShelf& cs,
        uint8_t allowed_mask = MASK_ALL_3P,
        uint64_t max_steps = 1000000,
        bool reset_mem = true) {
        RunResult res{};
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
        vm.shelf = cs.shelf_f;
        vm.tower_id = cs.tower_id;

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

        JitRuntimeCtx ctx;
        ctx.vm = &vm;
        ctx.regs_base = vm.regs.data();
        ctx.mem_base = &vm.mem[0][0];
        ctx.shelf = vm.shelf;
        ctx.tower_id = vm.tower_id;
        ctx.gear_mask = vm.gear_mask;
        ctx.human_approved = vm.human_approved ? 1 : 0;
        ctx.in_whatif_sandbox = vm.in_whatif_sandbox ? 1 : 0;
        ctx.helper_exec = reinterpret_cast<void*>(&tit_jit_helper_exec);

        for (uint8_t ph = 0; ph < 3; ++ph) {
            if ((allowed_mask & (1u << ph)) == 0) continue;
            if (!cs.has_rail[ph]) continue;

            // Hardware boundary: wipe scratch registers t0..t8 per phase rail!
            vm.regs.fill(0);
            vm.call_stack.clear();
            vm.phase = ph;
            vm.pc = 0;

            uint64_t rem_before = (res.steps < max_steps) ? (max_steps - res.steps) : 0;
            ctx.steps_left = rem_before;
            ctx.trap_code = 0;
            ctx.call_sp = 0;
            ctx.phase = ph;
            ctx.halted = 0;

            cs.rails[ph].invoke(&ctx);

            res.steps += (rem_before - ctx.steps_left);
            Trap tr = static_cast<Trap>(ctx.trap_code);
            if (tr != Trap::NONE) {
                return fail_trap(tr);
            }
            if (res.steps >= max_steps) {
                return fail_trap(Trap::STEP_LIMIT_EXCEEDED);
            }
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

    static RunResult run_wave_shelf_2t(
        TritVM& vm,
        const WaveBundle& bundle,
        uint8_t tower_id,
        uint8_t shelf_f,
        uint8_t allowed_mask = MASK_ALL_3P,
        uint64_t max_steps = 1000000,
        bool reset_mem = true) {
        const ShelfWave* sh = bundle.find_shelf(tower_id, shelf_f);
        if (!sh) {
            RunResult res{};
            res.halted_cleanly = false;
            res.trap = Trap::INVALID_REG_OR_ADDR;
            res.status_trit = -1;
            return res;
        }
        uint8_t eff_mask = static_cast<uint8_t>(allowed_mask & bundle.phase_mask);
        CompiledShelf cs = compile_shelf(*sh, eff_mask);
        return run_compiled_shelf(vm, cs, eff_mask, max_steps, reset_mem);
    }
};

#else

// Non-ARM64 fallback: transparently delegates to TritVM interpreter
class TitJitArm64 {
public:
    static RunResult run_program(TritVM& vm, const Program& prog, uint64_t max_steps = 1000000) {
        return vm.run(prog, max_steps, false);
    }

    static RunResult run_wave_shelf_2t(
        TritVM& vm,
        const WaveBundle& bundle,
        uint8_t tower_id,
        uint8_t shelf_f,
        uint8_t allowed_mask = MASK_ALL_3P,
        uint64_t max_steps = 1000000,
        bool reset_mem = true) {
        return ::tit::run_wave_shelf_2t(vm, bundle, tower_id, shelf_f, allowed_mask, max_steps, false, reset_mem);
    }
};

#endif

}  // namespace tit
