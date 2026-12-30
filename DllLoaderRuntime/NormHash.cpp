#ifdef _WIN32
#include "pch.h"
#endif
#include "NormHash.h"

#include <cstring>

#include "../third-party/hde/hde64.h"

// 归一化规则与 tools/aobgen.py 的 instruction_mask 完全对齐（判据见 NormHash.h）。
//
// 为什么需要上下文：aobgen 判"这条分支是否跳出函数体"要用函数边界，"disp32 是不是
// 数据表索引"要用数据段下界。只有字节没有这两样，就只能做位置相关清零那一半，
// 短函数上尤其吃亏——prolog 只有 4~10 字节，清少了跨版本就不稳。

namespace NormHash {

namespace {

constexpr size_t kMaxHeadBytes = 32;   // 参与归一化的函数头字节上限
constexpr size_t kHashBytes    = 16;   // 参与哈希的字节上限

size_t ImmBytes(uint32_t flags) {
    if (flags & F_IMM8)  return 1;
    if (flags & F_IMM16) return 2;
    if (flags & F_IMM32) return 4;
    if (flags & F_IMM64) return 8;
    return 0;
}

size_t DispBytes(uint32_t flags) {
    if (flags & F_DISP8)  return 1;
    if (flags & F_DISP16) return 2;
    if (flags & F_DISP32) return 4;
    return 0;
}

// 从指令字节里读有符号立即数（rel8/rel16/rel32）。hde64s 不含偏移字段，
// 按 x86-64 的字节序 [前缀][opcode][modrm][sib][disp][imm] 反推：
//   immOff  = len - immBytes
//   dispOff = len - immBytes - dispBytes
int64_t ReadRel(const uint8_t* insn, size_t len, uint32_t flags) {
    const size_t immBytes = ImmBytes(flags);
    if (immBytes == 0 || immBytes > len) return 0;
    const size_t immOff = len - immBytes;
    switch (immBytes) {
        case 1: { int8_t  v; std::memcpy(&v, insn + immOff, 1); return v; }
        case 2: { int16_t v; std::memcpy(&v, insn + immOff, 2); return v; }
        case 4: { int32_t v; std::memcpy(&v, insn + immOff, 4); return v; }
        default: return 0;
    }
}

void Wipe(uint8_t* buf, size_t bufLen, size_t off, size_t n) {
    if (off == 0 || n == 0) return;            // 偏移 0 是操作码，不能清
    for (size_t k = 0; k < n && off + k < bufLen; ++k) {
        buf[off + k] = 0;
    }
}

size_t NormalizeInstructionsFull(uint8_t* buf, size_t n, uint32_t codeRva, const Context* ctx) {
    size_t off = 0;
    while (off < n) {
        hde64s hs;
        const unsigned int len = hde64_disasm(buf + off, &hs);
        if (hs.flags & F_ERROR) break;
        if (len == 0 || len > 15) break;
        if (off + len > n) break;

        const size_t immBytes  = ImmBytes(hs.flags);
        const size_t dispBytes = DispBytes(hs.flags);
        const size_t immOff    = immBytes ? (len - immBytes) : 0;
        const size_t dispOff   = (immBytes + dispBytes <= len)
                                 ? (len - immBytes - dispBytes) : 0;

        // ---- 相对分支 ----
        if (hs.flags & F_RELATIVE) {
            bool keep = false;
            if (ctx != nullptr && ctx->funcEnd > ctx->funcBegin) {
                const int64_t rel = ReadRel(buf + off, len, hs.flags);
                const int64_t tgt = static_cast<int64_t>(codeRva + off + len) + rel;
                keep = tgt >= static_cast<int64_t>(ctx->funcBegin) &&
                       tgt <  static_cast<int64_t>(ctx->funcEnd);
            }
            if (!keep && immBytes != 0 && immBytes <= 4) {
                Wipe(buf, n, off + immOff, immBytes);
            }
        }

        // ---- 内存操作数的 disp ----
        const bool hasModrm = (hs.flags & F_MODRM) != 0;
        const bool isMem = hasModrm && hs.modrm_mod != 3;
        if (isMem && (hs.flags & F_DISP32) && dispBytes == 4) {
            const bool ripRel = (hs.modrm_mod == 0) && (hs.modrm_rm == 5) &&
                                (hs.flags & F_SIB) == 0;
            if (ripRel) {
                Wipe(buf, n, off + dispOff, 4);
            } else if (ctx != nullptr && ctx->dataFloor != 0) {
                // SIB base==5 且 mod==0：绝对地址 [index*scale+disp32]；
                // 其余是寄存器相对偏移，只有大到越过数据段下界才可能是全局地址。
                int32_t disp = 0;
                std::memcpy(&disp, buf + off + dispOff, 4);
                // 与 aobgen 的 BuildMask 对齐：只按 disp 数值判断，
                // 不对 SIB 绝对寻址特殊处理（反例 mov rax, gs:[0x58]，disp=0x58 必须保留）。
                if (disp >= 0 && static_cast<uint32_t>(disp) >= ctx->dataFloor) {
                    Wipe(buf, n, off + dispOff, 4);
                }
            }
        }

        // ---- movabs imm64 ----
        if ((hs.flags & F_IMM64) && (hs.flags & F_RELATIVE) == 0 &&
            ctx != nullptr && ctx->imageSize != 0 && immBytes == 8) {
            uint64_t v = 0;
            std::memcpy(&v, buf + off + immOff, 8);
            if (v < ctx->imageSize) {
                Wipe(buf, n, off + immOff, 8);
            }
        }

        off += len;
    }
    return off;
}

uint64_t HashHead(const uint8_t* code, size_t codeLen, uint32_t codeRva, const Context* ctx) {
    // 只归一化前 kMaxHeadBytes 字节，其余保持原样参与哈希（与旧实现一致）
    uint8_t buf[kMaxHeadBytes + 16] = {};
    const size_t n = codeLen < kMaxHeadBytes ? codeLen : kMaxHeadBytes;
    if (code != nullptr && n != 0) {
        std::memcpy(buf, code, n);
        NormalizeInstructionsFull(buf, n, codeRva, ctx);
    }
    const size_t hashLen = n < kHashBytes ? n : kHashBytes;
    return Fnv1a64(buf, hashLen);
}

} // namespace

uint64_t Fnv1a64(const uint8_t* data, size_t len) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < len; ++i) {
        h ^= data[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

uint64_t NormalizedHeadHash(const uint8_t* code, size_t codeLen, const Context& ctx) {
    return HashHead(code, codeLen, ctx.codeRva, &ctx);
}

uint64_t MaskedBodyHash(const uint8_t* code, size_t codeLen, const Context& ctx) {
    constexpr size_t kMaxBody = 4096;
    const size_t n = codeLen < kMaxBody ? codeLen : kMaxBody;
    if (code == nullptr || n == 0) return 0;
    uint8_t buf[kMaxBody + 16] = {};
    std::memcpy(buf, code, n);
    const size_t covered = NormalizeInstructionsFull(buf, n, ctx.codeRva, &ctx);
    // 与 helper 对齐：被截断的最后一条指令整条舍弃，不参与哈希。
    const size_t nn = covered < n ? covered : n;
    return Fnv1a64(buf, nn);
}

uint64_t NormalizedHeadHash(const uint8_t* code, size_t codeLen) {
    Context none;    // 全 0：funcEnd/imageSize 为 0 -> 只做位置相关清零
    return HashHead(code, codeLen, 0, &none);
}

} // namespace NormHash
