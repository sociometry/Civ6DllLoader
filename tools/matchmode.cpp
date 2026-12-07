
// matchmode — buildcalc 的 match 子命令：离线跨版本匹配分析。
//   v1 .pdata 解析 + CHAININFO 折叠 + LIS 对齐
//   v2 函数头哈希校验（撤销误配）+ 恢复（补回漏配）
// 用法： buildcalc match <old.exe> <new.exe>
// 校准（DX11）：折叠 46,821/46,822；对齐命中 45,911

#include <cstdint>
#include <cstdio>
#include "../third_party/hde/hde64.h"
#include <cstring>
#include <cctype>
#include <vector>
#include <algorithm>
#include <iterator>
#include <unordered_map>
#include <unordered_set>
#include <string>
#include "../DllLoaderRuntime/NormHash.h"
#include "../third_party/lzma/LzmaDec.h"

namespace matchmode {

namespace {

constexpr uint8_t kUnwFlagChainInfo = 0x04;

struct Section { char name[9] = {}; uint32_t va = 0, vsize = 0, rawptr = 0, rawsize = 0; };
struct Pe {
    std::vector<uint8_t> raw;
    std::vector<Section> secs;
    uint32_t sizeOfImage = 0, dataFloor = 0, imageBase = 0;
    uint64_t imageBase64 = 0;
    bool ok = false;
};

Pe LoadPe(const char* path) {
    Pe pe;
    FILE* f = std::fopen(path, "rb");
    if (f == nullptr) return pe;
    std::fseek(f, 0, SEEK_END);
    const long n = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (n <= 0) { std::fclose(f); return pe; }
    pe.raw.resize(static_cast<size_t>(n));
    const size_t got = std::fread(pe.raw.data(), 1, pe.raw.size(), f);
    std::fclose(f);
    if (got != pe.raw.size() || pe.raw.size() < 0x200) return pe;
    const uint8_t* b = pe.raw.data();
    uint32_t e = 0;
    std::memcpy(&e, b + 0x3C, 4);
    const size_t fh = static_cast<size_t>(e) + 4;
    if (fh + 20 > pe.raw.size()) return pe;
    uint16_t nsec = 0, optSize = 0;
    std::memcpy(&nsec, b + fh + 2, 2);
    std::memcpy(&optSize, b + fh + 16, 2);
    const size_t opt = fh + 20;
    std::memcpy(&pe.sizeOfImage, b + opt + 56, 4);
    // ImageBase 在 PE32+ 里是 8 字节（低 4 字节单独读会得到 0x40000000），
    // 必须按 OptionalHeader.Magic 判断宽度，否则 RVA 换算全错。
    {
        uint16_t magic = 0;
        std::memcpy(&magic, b + opt, 2);
        uint32_t lo = 0, hi = 0;
        std::memcpy(&lo, b + opt + 24, 4);
        if (magic == 0x20B) std::memcpy(&hi, b + opt + 28, 4);
        pe.imageBase = lo;
        pe.imageBase64 = (static_cast<uint64_t>(hi) << 32) | lo;
    }
    const size_t secOff = opt + optSize;
    pe.dataFloor = pe.sizeOfImage;
    for (uint16_t i = 0; i < nsec; ++i) {
        const size_t o = secOff + static_cast<size_t>(i) * 40;
        if (o + 40 > pe.raw.size()) break;
        Section s;
        std::memcpy(s.name, b + o, 8);
        std::memcpy(&s.vsize, b + o + 8, 4);
        std::memcpy(&s.va, b + o + 12, 4);
        std::memcpy(&s.rawsize, b + o + 16, 4);
        std::memcpy(&s.rawptr, b + o + 20, 4);
        if (std::strncmp(s.name, ".data", 5) == 0 || std::strncmp(s.name, ".rdata", 6) == 0) {
            if (s.va != 0 && s.va < pe.dataFloor) pe.dataFloor = s.va;
        }
        pe.secs.push_back(s);
    }
    if (pe.dataFloor == pe.sizeOfImage) pe.dataFloor = 0;
    pe.ok = !pe.secs.empty();
    return pe;
}

const uint8_t* RvaToPtr(const Pe& pe, uint32_t rva, size_t need) {
    for (const Section& s : pe.secs) {
        const uint32_t span = s.vsize > s.rawsize ? s.vsize : s.rawsize;
        if (rva < s.va || rva >= s.va + span) continue;
        const uint32_t off = rva - s.va;
        if (static_cast<uint64_t>(off) + need > s.rawsize) return nullptr;
        const size_t fo = s.rawptr + off;
        if (fo + need > pe.raw.size()) return nullptr;
        return pe.raw.data() + fo;
    }
    return nullptr;
}

struct Raw { uint32_t begin = 0, size = 0, unwindRva = 0; uint64_t unwindHash = 0; uint32_t prolog = 0; };
struct Sig { uint32_t begin = 0, size = 0; uint64_t unwindHash = 0; uint32_t prolog = 0; };
struct Anchor { size_t oi = 0, ni = 0; };

std::vector<Raw> ParseRaw(const Pe& pe) {
    std::vector<Raw> out;
    const Section* pd = nullptr;
    for (const Section& s : pe.secs) if (std::strncmp(s.name, ".pdata", 6) == 0) pd = &s;
    if (pd == nullptr) return out;
    const size_t n = pd->vsize / 12;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const uint8_t* p = RvaToPtr(pe, pd->va + static_cast<uint32_t>(i * 12), 12);
        if (p == nullptr) break;
        uint32_t beg = 0, end = 0, unw = 0;
        std::memcpy(&beg, p, 4); std::memcpy(&end, p + 4, 4); std::memcpy(&unw, p + 8, 4);
        if (beg == 0 || end <= beg || end > pe.sizeOfImage || unw == 0) continue;
        const uint8_t* u = RvaToPtr(pe, unw, 4);
        if (u == nullptr) continue;
        const uint32_t codes = u[2];
        const uint32_t len = 4u + 2u * codes + ((codes & 1u) ? 2u : 0u);
        const uint8_t* ub = RvaToPtr(pe, unw, len);
        if (ub == nullptr) continue;
        Raw r; r.begin = beg; r.size = end - beg; r.unwindRva = unw;
        r.unwindHash = NormHash::Fnv1a64(ub, len);
        r.prolog = ub[1];
        out.push_back(r);
    }
    std::stable_sort(out.begin(), out.end(), [](const Raw& x, const Raw& y) { return x.begin < y.begin; });
    return out;
}

uint32_t ChainPrimary(const Pe& pe, const std::vector<Raw>& tab, uint32_t begin) {
    for (int depth = 0; depth < 8; ++depth) {
        size_t lo = 0, hi = tab.size(); uint32_t u = 0;
        while (lo < hi) {
            const size_t mid = lo + (hi - lo) / 2;
            if (tab[mid].begin < begin) lo = mid + 1;
            else if (tab[mid].begin > begin) hi = mid;
            else { u = tab[mid].unwindRva; break; }
        }
        if (u == 0) return begin;
        const uint8_t* un = RvaToPtr(pe, u, 4);
        if (un == nullptr) return begin;
        if (((un[0] >> 3) & kUnwFlagChainInfo) == 0) return begin;
        const uint32_t codes = un[2];
        const uint32_t off = u + 4u + 2u * codes + ((codes & 1u) ? 2u : 0u);
        const uint8_t* ch = RvaToPtr(pe, off, 12);
        if (ch == nullptr) return begin;
        uint32_t nb = 0; std::memcpy(&nb, ch, 4);
        if (nb == 0 || nb == begin) return begin;
        begin = nb;
    }
    return begin;
}

std::vector<Sig> Fold(const Pe& pe, const std::vector<Raw>& raw) {
    std::vector<Sig> folded;
    std::unordered_map<uint32_t, size_t> idx;
    idx.reserve(raw.size());
    folded.reserve(raw.size());
    for (const Raw& e : raw) {
        const uint32_t p = ChainPrimary(pe, raw, e.begin);
        const auto it = idx.find(p);
        if (it == idx.end()) {
            idx[p] = folded.size();
            folded.push_back(Sig{ p, e.size, e.unwindHash, e.prolog });
        } else {
            Sig& f = folded[it->second];
            const uint32_t end = e.begin + e.size;
            if (end > f.begin + f.size) f.size = end - f.begin;
        }
    }
    std::stable_sort(folded.begin(), folded.end(),
        [](const Sig& x, const Sig& y) { return x.begin < y.begin; });
    return folded;
}

inline uint64_t KeyOf(const Sig& s) {
    uint64_t k = s.unwindHash;
    k ^= (static_cast<uint64_t>(s.size) * 0x9E3779B97F4A7C15ull);
    return k;
}

// 函数头哈希（与运行时同口径：min(size,32) 字节，取前 16 字节）
uint64_t HeadHash(const Pe& pe, const Sig& s) {
    // 与运行时同口径：长度取 SizeOfProlog（unwind[1]），上限 32。
    const size_t n = s.prolog < 32 ? s.prolog : 32;
    if (n == 0) return 0;
    const uint8_t* code = RvaToPtr(pe, s.begin, n);
    if (code == nullptr) return 0;
    NormHash::Context ctx;
    ctx.codeRva = s.begin;
    ctx.funcBegin = s.begin;
    ctx.funcEnd = s.begin + s.size;
    ctx.dataFloor = pe.dataFloor;
    ctx.imageSize = pe.sizeOfImage;
    return NormHash::NormalizedHeadHash(code, n, ctx);
}

// ---- 容器读取（C6XC 信封 + C6SD v4）----
// 目的：v2 的头哈希必须用**构建期存进容器的值**，本地重算会因上下文差异系统性偏移
// （实测：重算 rejected 0 / recovered 22，运行时 1215 / 72）。

#pragma pack(push, 1)
struct ContainerHeader {
    char magic[4]; uint32_t version, moduleCount, moduleTableOffset, moduleTableSize;
    uint32_t dataOffset, flags, reserved;
};
struct ModuleDesc {
    uint32_t imageId, baseSizeOfImage, baseTimeDateStamp, pdataOffset, pdataCount;
    uint32_t symbolOffset, symbolCount, vtableOffset, vtableSlotCount, heapOffset, heapSize;
    uint32_t aobOffset, aobSize, stringTableOffset, stringCount, strRefOffset;
};
struct SymbolEntry {
    uint32_t demangledNameOffset, mangledNameOffset, old_rva;
    uint8_t kind; uint16_t vtableSlotCount; uint8_t reserved;
    uint64_t normHeadHash;
    uint32_t reserved2, reserved3;
};
#pragma pack(pop)

struct SzAllocator final : ISzAlloc {
    static void* AllocImpl(void*, size_t n) { return std::malloc(n); }
    static void FreeImpl(void*, void* p) { std::free(p); }
    SzAllocator() { Alloc = &AllocImpl; Free = &FreeImpl; }
};

struct AobInfo { uint32_t bodySize = 0, windowOffset = 0; uint64_t fullHash = 0; size_t dataOffset = 0; };

// 把 PE 按映像布局复制成连续内存（等于加载后的样子）。
// 单趟叶子扫描必须在连续映像上滑窗，直接拿文件字节会因为段间空洞而错位。
std::vector<uint8_t> ImageOf(const Pe& pe) {
    std::vector<uint8_t> img(pe.sizeOfImage, 0);
    if (!pe.ok) return img;
    for (const Section& s : pe.secs) {
        if (s.vsize == 0 || s.rawsize == 0) continue;
        const uint32_t n = s.vsize < s.rawsize ? s.vsize : s.rawsize;
        if (static_cast<uint64_t>(s.va) + n > pe.sizeOfImage) continue;
        if (s.rawptr + n > pe.raw.size()) continue;
        std::memcpy(img.data() + s.va, pe.raw.data() + s.rawptr, n);
    }
    return img;
}

// 读 AOB 段：按符号顺序消费（只有 kind==0 的符号带 AOB），每条：
//   <I packed><H windowOffset><Q fullHash><body bs><mask bs>  +  <I nVices><n*8B>
struct VicePair { uint32_t callIndex; uint32_t calleeIdx; };

bool LoadAob(const std::vector<uint8_t>& c, uint32_t imageId,
    std::unordered_map<uint32_t, AobInfo>& byRva, std::vector<uint8_t>& aobData,
    std::vector<uint32_t>* outOrder = nullptr,
    std::vector<std::vector<VicePair>>* outVices = nullptr) {
    if (c.size() < sizeof(ContainerHeader)) return false;
    ContainerHeader h{};
    std::memcpy(&h, c.data(), sizeof(h));
    if (std::memcmp(h.magic, "C6SD", 4) != 0) return false;
    for (uint32_t mi = 0; mi < h.moduleCount; ++mi) {
        const uint64_t mo = static_cast<uint64_t>(h.moduleTableOffset) +
            static_cast<uint64_t>(mi) * sizeof(ModuleDesc);
        if (mo + sizeof(ModuleDesc) > c.size()) break;
        ModuleDesc m{};
        std::memcpy(&m, c.data() + mo, sizeof(m));
        if (m.imageId != imageId || m.aobSize == 0) continue;
        const uint64_t aobEnd = static_cast<uint64_t>(m.aobOffset) + m.aobSize;
        uint64_t cur = m.aobOffset;
        for (uint32_t i = 0; i < m.symbolCount; ++i) {
            const uint64_t so = static_cast<uint64_t>(m.symbolOffset) +
                static_cast<uint64_t>(i) * sizeof(SymbolEntry);
            if (so + sizeof(SymbolEntry) > c.size()) break;
            SymbolEntry s{};
            std::memcpy(&s, c.data() + so, sizeof(s));
            if (s.kind != 0) continue;
            if (cur + 4 > aobEnd) break;
            uint32_t packed = 0;
            std::memcpy(&packed, c.data() + cur, 4);
            cur += 4;
            const uint32_t bodySize = packed & 0x00FFFFFFu;
            if (bodySize == 0 || bodySize > 256) break;
            uint16_t winOff = 0;
            if (cur + 2 <= aobEnd) { std::memcpy(&winOff, c.data() + cur, 2); cur += 2; }
            uint64_t fh = 0;
            if (cur + 8 <= aobEnd) { std::memcpy(&fh, c.data() + cur, 8); cur += 8; }
            const uint64_t span = static_cast<uint64_t>(bodySize) * 2;
            if (cur + span > aobEnd) break;
            AobInfo info;
            info.bodySize = bodySize;
            info.windowOffset = winOff;
            info.fullHash = fh;
            info.dataOffset = aobData.size();
            aobData.insert(aobData.end(), c.begin() + cur, c.begin() + cur + span);
            cur += span;
            // vices
            if (cur + 4 <= aobEnd) {
                uint32_t nv = 0;
                std::memcpy(&nv, c.data() + cur, 4);
                cur += 4;
                const uint64_t need = static_cast<uint64_t>(nv) * 8;
                if (cur + need <= aobEnd) {
                    if (outVices != nullptr) {
                        std::vector<VicePair> vs;
                        vs.reserve(nv);
                        for (uint32_t v = 0; v < nv; ++v) {
                            VicePair p{};
                            std::memcpy(&p.callIndex, c.data() + cur + v * 8, 4);
                            std::memcpy(&p.calleeIdx, c.data() + cur + v * 8 + 4, 4);
                            vs.push_back(p);
                        }
                        outVices->push_back(std::move(vs));
                    }
                    cur += need;
                } else break;
            }
            byRva.emplace(s.old_rva, info);
            if (outOrder != nullptr) outOrder->push_back(s.old_rva);
        }
        return true;
    }
    return false;
}

struct VtSlot { uint32_t offset; uint32_t funcRva; };
struct VtInfo { uint32_t oldRva; std::vector<VtSlot> slots; };

bool LoadVtables(const std::vector<uint8_t>& c, uint32_t imageId, std::vector<VtInfo>& out) {
    if (c.size() < sizeof(ContainerHeader)) return false;
    ContainerHeader h{};
    std::memcpy(&h, c.data(), sizeof(h));
    if (std::memcmp(h.magic, "C6SD", 4) != 0) return false;
    for (uint32_t mi = 0; mi < h.moduleCount; ++mi) {
        const uint64_t mo = static_cast<uint64_t>(h.moduleTableOffset) +
            static_cast<uint64_t>(mi) * sizeof(ModuleDesc);
        if (mo + sizeof(ModuleDesc) > c.size()) break;
        ModuleDesc m{};
        std::memcpy(&m, c.data() + mo, sizeof(m));
        if (m.imageId != imageId || m.vtableSlotCount == 0) continue;
        uint32_t slotCursor = 0;
        for (uint32_t i = 0; i < m.symbolCount; ++i) {
            const uint64_t so = static_cast<uint64_t>(m.symbolOffset) +
                static_cast<uint64_t>(i) * sizeof(SymbolEntry);
            if (so + sizeof(SymbolEntry) > c.size()) break;
            SymbolEntry s{};
            std::memcpy(&s, c.data() + so, sizeof(s));
            if (s.kind != 1 || s.vtableSlotCount == 0) continue;
            VtInfo v; v.oldRva = s.old_rva;
            for (uint16_t k = 0; k < s.vtableSlotCount; ++k) {
                const uint64_t off = static_cast<uint64_t>(m.vtableOffset) +
                    static_cast<uint64_t>(slotCursor) * 8;
                ++slotCursor;
                if (off + 8 > c.size()) break;
                VtSlot sl{};
                std::memcpy(&sl.offset, c.data() + off, 4);
                std::memcpy(&sl.funcRva, c.data() + off + 4, 4);
                v.slots.push_back(sl);
            }
            out.push_back(std::move(v));
        }
        return true;
    }
    return false;
}

SzAllocator g_alloc;

bool LzmaDecodeRaw(const uint8_t* payload, size_t payloadLen, uint32_t origSize,
    std::vector<uint8_t>& out) {
    constexpr size_t kHdr = 13;   // 5 字节 props + 8 字节 size
    if (payloadLen <= kHdr) return false;
    uint64_t declared = 0;
    for (int i = 0; i < 8; ++i) declared |= static_cast<uint64_t>(payload[5 + i]) << (8 * i);
    if (declared != UINT64_MAX && declared != origSize) return false;
    const uint8_t propsByte = payload[0];
    const uint32_t dictSize = static_cast<uint32_t>(payload[1]) |
        (static_cast<uint32_t>(payload[2]) << 8) |
        (static_cast<uint32_t>(payload[3]) << 16) |
        (static_cast<uint32_t>(payload[4]) << 24);
    if (propsByte >= (9 * 5 * 5) || dictSize == 0) return false;

    out.resize(origSize);
    SizeT destLen = static_cast<SizeT>(origSize);
    SizeT srcLen = static_cast<SizeT>(payloadLen - kHdr);
    ELzmaStatus status = LZMA_STATUS_NOT_SPECIFIED;
    const SRes res = LzmaDecode(out.data(), &destLen, payload + kHdr, &srcLen,
        payload, LZMA_PROPS_SIZE, LZMA_FINISH_END, &status, &g_alloc);
    if (res != SZ_OK || destLen != origSize) { out.clear(); return false; }
    return srcLen == payloadLen - kHdr;
}

bool LoadContainer(const char* path, std::vector<uint8_t>& container) {
    std::vector<uint8_t> blob;
    FILE* f = std::fopen(path, "rb");
    if (f == nullptr) return false;
    std::fseek(f, 0, SEEK_END);
    const long n = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (n <= 0) { std::fclose(f); return false; }
    blob.resize(static_cast<size_t>(n));
    const size_t got = std::fread(blob.data(), 1, blob.size(), f);
    std::fclose(f);
    if (got != blob.size()) return false;

    if (blob.size() >= 4 && std::memcmp(blob.data(), "C6SD", 4) == 0) {
        container = std::move(blob);
        return true;
    }
    if (blob.size() < 12 || std::memcmp(blob.data(), "C6XC", 4) != 0) return false;
    uint32_t algo = 0, orig = 0;
    std::memcpy(&algo, blob.data() + 4, 4);
    std::memcpy(&orig, blob.data() + 8, 4);
    if (algo != 1) return false;   // 1 = lzma
    return LzmaDecodeRaw(blob.data() + 12, blob.size() - 12, orig, container);
}

// 取某个 imageId 模块的函数头哈希：old_rva -> normHeadHash
std::unordered_map<uint32_t, uint32_t> LoadSymbolSizes(const std::vector<uint8_t>& c, uint32_t imageId) {
    std::unordered_map<uint32_t, uint32_t> out;
    if (c.size() < sizeof(ContainerHeader)) return out;
    ContainerHeader h{};
    std::memcpy(&h, c.data(), sizeof(h));
    if (std::memcmp(h.magic, "C6SD", 4) != 0) return out;
    for (uint32_t i = 0; i < h.moduleCount; ++i) {
        const uint64_t off = static_cast<uint64_t>(h.moduleTableOffset) +
            static_cast<uint64_t>(i) * sizeof(ModuleDesc);
        if (off + sizeof(ModuleDesc) > c.size()) break;
        ModuleDesc m{};
        std::memcpy(&m, c.data() + off, sizeof(m));
        if (m.imageId != imageId) continue;
        for (uint32_t k = 0; k < m.symbolCount; ++k) {
            const uint64_t so = static_cast<uint64_t>(m.symbolOffset) +
                static_cast<uint64_t>(k) * sizeof(SymbolEntry);
            if (so + sizeof(SymbolEntry) > c.size()) break;
            SymbolEntry s{};
            std::memcpy(&s, c.data() + so, sizeof(s));
            if (s.kind == 0 && s.reserved2 != 0) out.emplace(s.old_rva, s.reserved2);
        }
    }
    return out;
}

std::unordered_map<uint32_t, uint64_t> LoadHeadHashes(const std::vector<uint8_t>& c, uint32_t imageId) {
    std::unordered_map<uint32_t, uint64_t> out;
    if (c.size() < sizeof(ContainerHeader)) return out;
    ContainerHeader h{};
    std::memcpy(&h, c.data(), sizeof(h));
    if (std::memcmp(h.magic, "C6SD", 4) != 0) return out;
    for (uint32_t i = 0; i < h.moduleCount; ++i) {
        const uint64_t off = static_cast<uint64_t>(h.moduleTableOffset) +
            static_cast<uint64_t>(i) * sizeof(ModuleDesc);
        if (off + sizeof(ModuleDesc) > c.size()) break;
        ModuleDesc m{};
        std::memcpy(&m, c.data() + off, sizeof(m));
        if (m.imageId != imageId) continue;
        for (uint32_t k = 0; k < m.symbolCount; ++k) {
            const uint64_t so = static_cast<uint64_t>(m.symbolOffset) +
                static_cast<uint64_t>(k) * sizeof(SymbolEntry);
            if (so + sizeof(SymbolEntry) > c.size()) break;
            SymbolEntry s{};
            std::memcpy(&s, c.data() + so, sizeof(s));
            if (s.kind != 0 || s.normHeadHash == 0) continue;
            out.emplace(s.old_rva, s.normHeadHash);
        }
    }
    return out;
}

}  // namespace

int Run(int argc, char** argv) {
    if (argc < 4) {
        std::fprintf(stderr, "usage: buildcalc match <old.exe> <new.exe>\n");
        return 2;
    }
    const Pe A = LoadPe(argv[2]);
    const Pe B = LoadPe(argv[3]);
    if (!A.ok || !B.ok) { std::fprintf(stderr, "cannot parse PE\n"); return 2; }

    const auto rawA = ParseRaw(A), rawB = ParseRaw(B);
    const auto oldT = Fold(A, rawA), newT = Fold(B, rawB);
    const uint32_t kImageId = (argc >= 6) ? static_cast<uint32_t>(std::atoi(argv[5])) : 1u;
    std::printf("[v1] raw pdata : old=%zu new=%zu  image=%u\n", rawA.size(), rawB.size(), kImageId);
    std::printf("[v1] folded    : old=%zu new=%zu\n", oldT.size(), newT.size());

    const size_t n = oldT.size(), m = newT.size();
    std::unordered_map<uint64_t, std::vector<size_t>> ob, nb;
    ob.reserve(n * 2); nb.reserve(m * 2);
    for (size_t i = 0; i < n; ++i) ob[KeyOf(oldT[i])].push_back(i);
    for (size_t i = 0; i < m; ++i) nb[KeyOf(newT[i])].push_back(i);

    std::vector<char> newUsed(m, 0);
    std::vector<Anchor> anchors;
    for (size_t i = 0; i < n; ++i) {
        const auto it = nb.find(KeyOf(oldT[i]));
        if (it == nb.end() || it->second.size() != 1) continue;
        const size_t j = it->second[0];
        if (newUsed[j]) continue;
        newUsed[j] = 1;
        anchors.push_back(Anchor{ i, j });
    }
    std::stable_sort(anchors.begin(), anchors.end(),
        [](const Anchor& x, const Anchor& y) { return x.oi < y.oi; });

    std::vector<size_t> tails, tailIdx, prev(anchors.size(), SIZE_MAX);
    for (size_t i = 0; i < anchors.size(); ++i) {
        const size_t j = anchors[i].ni;
        const auto it = std::lower_bound(tails.begin(), tails.end(), j);
        const size_t pos = static_cast<size_t>(it - tails.begin());
        if (pos != 0) prev[i] = tailIdx[pos - 1];
        if (it == tails.end()) { tails.push_back(j); tailIdx.push_back(i); }
        else { *it = j; tailIdx[pos] = i; }
    }
    std::vector<Anchor> chain;
    if (!tailIdx.empty()) {
        size_t cur = tailIdx.back();
        while (cur != SIZE_MAX) { chain.push_back(anchors[cur]); cur = prev[cur]; }
        std::reverse(chain.begin(), chain.end());
    }
    std::printf("[v1] anchors=%zu chain=%zu\n", anchors.size(), chain.size());

    std::vector<uint32_t> mapping(n, UINT32_MAX);
    // 置信度：1=强（唯一匹配 / 字符串 / 深度<=3 的调用关系）
    //         2=中（64 字节 AOB / 深度 2 的调用关系）
    //         3=低（LIS 段内配对，可被清洗）
    std::vector<uint8_t> conf(n, 0);
    // 第一步只认「唯一匹配」本身：所有锚点全部采纳，LIS 只用来划分插值区间。
    // 之前只用链上的锚点，等于用「地址必须递增」这条位置假设否决唯一证据——
    // 布局重排时链外的正确配对会被白丢。
    // 链上的锚点顺序一致 -> 强；链外的（破坏了地址递增）-> 中，允许后续被否决
    // v2 试验：所有唯一锚点都视为强证据；LIS 只用于划分插值区间。
    for (const Anchor& a : anchors) {
        mapping[a.oi] = static_cast<uint32_t>(a.ni);
        conf[a.oi] = 1;
    }

    // 可选的"调用者数量"判据：位置推断只在这一条也成立时才允许填充。
    // 同名函数族（GetHash<T>/GetName<T>）字节上分不开，但被调用次数往往不同，
    // 用它可以挡掉一部分"配到隔壁同形函数"的猜测。
    std::unordered_map<uint32_t, uint32_t> g_oldCallerCnt;   // 旧 RVA -> 被 call 次数
    std::unordered_map<uint32_t, uint32_t> g_newCallerCnt;   // 新 RVA -> 被 call 次数
    bool g_useCallerCnt = false;
    const auto fillByKey = [&](size_t ob0, size_t ob1, size_t nbb, size_t nb1) {
        if (ob0 >= ob1 || nbb >= nb1) return;
        if (ob1 > n) ob1 = n;
        if (nb1 > m) nb1 = m;
        std::unordered_map<uint64_t, std::vector<size_t>> seg;
        seg.reserve((nb1 - nbb) * 2);
        // 已被内容证据占住的新槽位不参与配对：插值只填剩下的空位
        for (size_t j = nbb; j < nb1; ++j) {
            if (newUsed[j]) continue;
            seg[KeyOf(newT[j])].push_back(j);
        }
        std::unordered_map<uint64_t, size_t> ptr;
        size_t lastj = 0; bool haveLast = false;
        for (size_t i = ob0; i < ob1; ++i) {
            if (mapping[i] != UINT32_MAX) continue;
            const auto sit = seg.find(KeyOf(oldT[i]));
            if (sit == seg.end()) continue;
            const auto& lst = sit->second;
            size_t& p = ptr[KeyOf(oldT[i])];
            while (p < lst.size() && haveLast && lst[p] <= lastj) ++p;
            if (p >= lst.size()) continue;
            size_t pick = SIZE_MAX;
            if (g_useCallerCnt) {
                const uint32_t oc = g_oldCallerCnt[oldT[i].begin];
                // 在剩余候选里挑"调用者数量一致"的那个；一个都没有就弃权（fail-closed）
                for (size_t q = p; q < lst.size(); ++q) {
                    if (haveLast && lst[q] <= lastj) continue;
                    if (g_newCallerCnt[newT[lst[q]].begin] != oc) continue;
                    pick = lst[q];
                    break;
                }
                if (pick == SIZE_MAX) continue;
            } else {
                pick = lst[p];
            }
            mapping[i] = static_cast<uint32_t>(pick);
            conf[i] = 3;
            newUsed[pick] = 1;
            lastj = pick; haveLast = true;
        }
    };
    // 默认与 loader 一致：位置插值延后到内容证据之后。
    // 设 MATCH_FILL_FIRST=1 可切回旧顺序做 A/B。
    const char* orderEnv = std::getenv("MATCH_FILL_FIRST");
    const bool fillLast = !(orderEnv != nullptr && orderEnv[0] == '1');
    const auto fillAll = [&]() {
        for (size_t k = 0; k + 1 < chain.size(); ++k) {
            fillByKey(chain[k].oi + 1, chain[k + 1].oi, chain[k].ni + 1, chain[k + 1].ni);
        }
        if (!chain.empty()) {
            fillByKey(0, chain.front().oi, 0, chain.front().ni);
            fillByKey(chain.back().oi + 1, n, chain.back().ni + 1, m);
        } else {
            fillByKey(0, n, 0, m);
        }
    };
    if (std::getenv("MATCH_TR") != nullptr) { for (size_t i9 = 0; i9 < n; ++i9) if (oldT[i9].begin == (uint32_t)strtoul(std::getenv("MATCH_TR"), nullptr, 0) && mapping[i9] != UINT32_MAX) std::printf("[tr] g -> 0x%X conf=%d\n", newT[mapping[i9]].begin, conf[i9]); }
    if (!fillLast) fillAll();
    else std::printf("[order] 段内配对延后到内容证据之后\n");

    size_t matched = 0, v1matched = 0;
    for (uint32_t v : mapping) if (v != UINT32_MAX) { ++matched; ++v1matched; }
    std::printf("[v1] matched   : %zu / %zu (%.2f%%)\n", matched, n, n ? 100.0 * matched / n : 0.0);

    // ---- v2：函数头哈希校验 + 恢复 ----
    // 旧侧必须用容器里存的值（构建期算的），不能本地重算：重算的上下文与构建期不同，
    // 会让校验退化成几乎不拒绝。新侧仍是实时计算（与运行时一致）。
    std::vector<uint8_t> cont;
    std::unordered_map<uint32_t, uint64_t> stored;
    std::unordered_map<uint32_t, uint32_t> oldSymbolSizes;
    const char* contPath = (argc >= 5) ? argv[4] : "DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp";
    if (LoadContainer(contPath, cont)) {
        stored = LoadHeadHashes(cont, kImageId);
        oldSymbolSizes = LoadSymbolSizes(cont, kImageId);
        std::printf("[v2] container loaded: %zu 条函数头哈希，%zu 条函数 size\n",
            stored.size(), oldSymbolSizes.size());
    } else {
        std::printf("[v2] 容器读取失败，退回本地重算（数字会偏）\n");
    }
    std::vector<uint64_t> headOld(n, 0), headNew(m, 0);
    for (size_t i = 0; i < n; ++i) {
        if (!stored.empty()) {
            const auto it = stored.find(oldT[i].begin);
            headOld[i] = (it != stored.end()) ? it->second : 0;
        } else {
            headOld[i] = HeadHash(A, oldT[i]);
        }
    }
    for (size_t i = 0; i < m; ++i) headNew[i] = HeadHash(B, newT[i]);

    // 诊断：容器里存的 headHash 与本地按 prolog 长度重算的是否一致。
    // 若大面积不一致，说明构建期用的是别的长度口径（例如 min(size,32)），
    // 新侧也必须按同一口径算，否则校验会多拒绝。
    if (!stored.empty()) {
        size_t same = 0, diff = 0, missing = 0;
        for (size_t i = 0; i < n; ++i) {
            const auto it = stored.find(oldT[i].begin);
            if (it == stored.end()) { ++missing; continue; }
            if (it->second == HeadHash(A, oldT[i])) ++same; else ++diff;
        }
        std::printf("[v2] 诊断: stored vs 本地重算 same=%zu diff=%zu missing=%zu\n",
            same, diff, missing);
    }

    size_t rejected = 0, rejStrong = 0, rejMid = 0, checked = 0, rejSameAddr = 0;
    for (size_t i = 0; i < n; ++i) {
        if (mapping[i] == UINT32_MAX) continue;
        const uint32_t j = mapping[i];
        if (headOld[i] == 0 || headNew[j] == 0) continue;
        ++checked;
        if (headOld[i] != headNew[j]) {
            if (std::getenv("MATCH_NO_HH_VETO") != nullptr) { ++rejected; continue; }  // 只统计不撤销
            if (oldT[i].begin == newT[j].begin) ++rejSameAddr;
            if (rejStrong + rejMid < 30) {
                std::printf("[v2] 否决样例: old=0x%X (size=0x%X h=%016llX) -> new=0x%X (size=0x%X h=%016llX)\n",
                    oldT[i].begin, oldT[i].size, (unsigned long long)headOld[i],
                    newT[j].begin, newT[j].size, (unsigned long long)headNew[j]);
            }
            mapping[i] = UINT32_MAX;
            ++rejected;
            if (conf[i] == 1) ++rejStrong; else ++rejMid;
        }
    }
    std::printf("[v2] 头哈希：检查 %zu 条，否决 %zu 条（强 %zu / 中 %zu），其中新旧地址相同 %zu 条\n",
        checked, rejected, rejStrong, rejMid, rejSameAddr);
    // 恢复：未映射且头哈希在新侧唯一
    // 与 loader 同序：头哈希校验在字符串之前，**全表恢复**在 vice 校验之后。
    // 恢复要看的"槽位是否已被占"依赖前面几步的成果，所以推迟。
    const auto runHeadRecovery = [&]() -> size_t {
    std::unordered_map<uint64_t, std::vector<size_t>> byHead;
    byHead.reserve(m * 2);
    for (size_t j = 0; j < m; ++j) if (headNew[j] != 0) byHead[headNew[j]].push_back(j);
    std::vector<char> used(m, 0);
    for (size_t i = 0; i < n; ++i) {
        if (mapping[i] != UINT32_MAX) used[mapping[i]] = 1;
    }
    size_t recovered = 0, ambiguousCount = 0;
    for (size_t i = 0; i < n; ++i) {
        if (mapping[i] != UINT32_MAX || headOld[i] == 0) continue;
        // AOB 已经先跑过：这里只处理仍未匹配的条目，天然是 AOB 优先。
        const auto it = byHead.find(headOld[i]);
        if (it == byHead.end()) continue;
        // 与运行时一致：统计**尚未被占用**的候选数，而不是列表总长度。
        // 列表里已被别的旧函数占掉的条目不算歧义。
        size_t pick = SIZE_MAX, cnt = 0, ambiguous = 0;
        for (size_t j : it->second) {
            if (used[j]) continue;
            pick = j;
            if (++cnt > 1) { ++ambiguous; break; }
        }
        if (cnt != 1) { ambiguousCount += ambiguous; continue; }
        mapping[i] = static_cast<uint32_t>(pick);
        conf[i] = 1;                     // 头哈希是内容证据 -> 强
        used[pick] = 1;
        ++recovered;
    }
    std::printf("[v2] head-hash recovered %zu (ambiguous %zu)\n", recovered, ambiguousCount);
    return recovered;
    };
    // 全表恢复推迟到 vice 校验之后（与 loader 同序）：恢复要看"槽位占用"，
    // 前面几步（字符串 / 传播 / vice 清洗）跑完才准。
    size_t recovered = 0;

    matched = 0;
    for (uint32_t v : mapping) if (v != UINT32_MAX) ++matched;
    const size_t v2matched = matched;

    // leafMap 从一开始就要存在：caller/callee 与后续阶段都会往里写。
    std::unordered_map<uint32_t, uint32_t> leafMap;

    // 位置插值必须排在最后：它按位次猜，一旦先跑就会占满槽位，
    // 后面所有内容证据（传播 / 字符串 / 叶子 AOB / vtable）都会被 occupied 挡掉。
    // 具体调用点见本函数末尾（所有内容阶段之后）。

    // 构建机路径里的 hash 段每个版本都变（G:\BuildAgent\work\<hash>\...），
    // 规范化成 \work\H\ 再比对，否则这条证据永远查不到。
    const auto NormBuildPath = [](const std::string& s) {
        static const char kWork[] = "\\work\\";
        std::string out = s;
        size_t p = 0;
        while ((p = out.find(kWork, p)) != std::string::npos) {
            size_t b = p + 6, e = b;
            while (e < out.size() && std::isxdigit(static_cast<unsigned char>(out[e]))) ++e;
            if (e - b >= 8 && e < out.size() && out[e] == '\\') {
                out.replace(b, e - b, "H");
                p = b + 1;
            } else {
                p = b;
            }
        }
        return out;
    };

    // ---- v3：函数体 AOB 恢复（在新表 pdata 入口处比对 body+mask）----
    std::unordered_map<uint32_t, AobInfo> aobByRva;
    std::vector<uint8_t> aobData;
    size_t v3 = 0;
    const auto runAobRecovery = [&]() -> size_t {
    if (!cont.empty() && LoadAob(cont, kImageId, aobByRva, aobData)) {
        std::vector<char> newUsed(m, 0);
        for (size_t i = 0; i < n; ++i) {
            if (mapping[i] != UINT32_MAX && mapping[i] < m) newUsed[mapping[i]] = 1;
        }
        std::unordered_map<uint64_t, std::vector<uint32_t>> byHead8;
        byHead8.reserve(m);
        for (size_t j = 0; j < m; ++j) {
            const Sig& e2 = newT[j];
            if (static_cast<uint64_t>(e2.begin) + 8 > B.sizeOfImage) continue;
            const uint8_t* p = RvaToPtr(B, e2.begin, 8);
            if (p == nullptr) continue;
            uint64_t k = 0;
            std::memcpy(&k, p, 8);
            byHead8[k].push_back(static_cast<uint32_t>(j));
        }
        for (size_t i = 0; i < n; ++i) {
            if (mapping[i] != UINT32_MAX) continue;
            const auto it = aobByRva.find(oldT[i].begin);
            if (it == aobByRva.end()) continue;
            const AobInfo& info = it->second;
            if (info.bodySize < 8) continue;
            const uint8_t* body = aobData.data() + info.dataOffset;
            const uint8_t* mask = body + info.bodySize;
            size_t seedOff = 0, seedLen = 0, cur2 = 0, curStart = 0;
            for (size_t k = 0; k < info.bodySize; ++k) {
                if (mask[k]) {
                    if (cur2 == 0) curStart = k;
                    if (++cur2 > seedLen) { seedLen = cur2; seedOff = curStart; }
                } else { cur2 = 0; }
            }
            if (seedLen < 8) continue;
            uint64_t seed = 0;
            std::memcpy(&seed, body + seedOff, 8);
            const std::vector<uint32_t>* cands = nullptr;
            std::vector<uint32_t> scanned;
            if (seedOff == 0 && info.windowOffset == 0) {
                const auto f = byHead8.find(seed);
                if (f != byHead8.end()) cands = &f->second;
            } else {
                for (size_t j = 0; j < m; ++j) {
                    const uint64_t so2 = static_cast<uint64_t>(newT[j].begin) +
                        info.windowOffset + seedOff;
                    if (so2 + 8 > B.sizeOfImage) continue;
                    const uint8_t* p = RvaToPtr(B, static_cast<uint32_t>(so2), 8);
                    if (p != nullptr && std::memcmp(p, &seed, 8) == 0) {
                        scanned.push_back(static_cast<uint32_t>(j));
                    }
                }
                cands = &scanned;
            }
            if (cands == nullptr) continue;
            uint32_t matchedIdx[8]; size_t matchCount = 0;
            for (uint32_t j : *cands) {
                if (newUsed[j]) continue;
                const uint64_t base2 = static_cast<uint64_t>(newT[j].begin) + info.windowOffset;
                if (base2 + info.bodySize > B.sizeOfImage) continue;
                const uint8_t* p2 = RvaToPtr(B, static_cast<uint32_t>(base2), info.bodySize);
                if (p2 == nullptr) continue;
                bool ok = true;
                for (size_t k = 0; k < info.bodySize; ++k) {
                    if (mask[k] && p2[k] != body[k]) { ok = false; break; }
                }
                if (!ok) continue;
                if (matchCount < 8) matchedIdx[matchCount] = j;
                if (++matchCount > 8) break;
            }
            if (matchCount == 0) continue;
            uint32_t pickIdx = matchedIdx[0];
            if (matchCount > 1) {
                if (info.fullHash == 0) continue;
                uint32_t pick = 0; size_t nEq = 0;
                for (size_t x = 0; x < matchCount && x < 8; ++x) {
                    const Sig& e2 = newT[matchedIdx[x]];
                    if (static_cast<uint64_t>(e2.begin) + e2.size > B.sizeOfImage) continue;
                    NormHash::Context hc;
                    hc.codeRva = e2.begin; hc.funcBegin = e2.begin;
                    hc.funcEnd = e2.begin + e2.size;
                    hc.dataFloor = B.dataFloor; hc.imageSize = B.sizeOfImage;
                    const uint8_t* p = RvaToPtr(B, e2.begin, e2.size);
                    if (p == nullptr) continue;
                    if (NormHash::MaskedBodyHash(p, e2.size, hc) == info.fullHash) {
                        pick = matchedIdx[x];
                        if (++nEq > 1) break;
                    }
                }
                if (nEq != 1) continue;
                pickIdx = pick;
            }
            mapping[i] = pickIdx;
            conf[i] = 2;                 // 64 字节 AOB -> 中
            newUsed[pickIdx] = 1;
            ++v3;
        }
        std::printf("[v3] body-AOB recovered %zu (aob entries %zu)\n", v3, aobByRva.size());
    } else {
        std::printf("[v3] AOB 段读取失败\n");
    }
    matched = 0;
    for (uint32_t v : mapping) if (v != UINT32_MAX) ++matched;
    std::printf("[v3] matched   : %zu / %zu (%.2f%%)  [%+ld]\n",
        matched, n, n ? 100.0 * matched / n : 0.0,
        static_cast<long>(matched) - static_cast<long>(v2matched));




        return v3;
    };
    const bool aobFirst = std::getenv("MATCH_AOB_FIRST") != nullptr;
    if (aobFirst) v3 = runAobRecovery();
    if (std::getenv("MATCH_TR") != nullptr) { for (size_t i9 = 0; i9 < n; ++i9) if (oldT[i9].begin == (uint32_t)strtoul(std::getenv("MATCH_TR"), nullptr, 0) && mapping[i9] != UINT32_MAX) std::printf("[tr] f -> 0x%X conf=%d\n", newT[mapping[i9]].begin, conf[i9]); }

    {
        const bool hhEarly = std::getenv("MATCH_HH_EARLY") != nullptr;
        if (hhEarly) recovered = runHeadRecovery();
    }

    // ---- v7：字符串反查叶子 ----
    // 叶子函数往往没有可用的代码指纹，但它引用的字符串是稳定的身份证据：
    //   旧侧：符号的 strRefs（容器里逐符号记录）
    //   新侧：.rdata 里同一字符串出现的位置 -> 哪些函数用 RIP 相对指令引用它
    // 多个引用取交集，唯一未占用的函数即为其位置。
    const auto runStringStage = [&]() -> size_t {
        size_t v7 = 0;
    if (!cont.empty()) {
        // 解析字符串池与 strRefs
        ContainerHeader ch{};
        std::memcpy(&ch, cont.data(), sizeof(ch));
        std::vector<std::string> strs;
        std::vector<std::vector<uint32_t>> symStrRefs;
        uint32_t stringCount = 0;
        for (uint32_t mi = 0; mi < ch.moduleCount; ++mi) {
            const uint64_t mo = static_cast<uint64_t>(ch.moduleTableOffset) +
                static_cast<uint64_t>(mi) * sizeof(ModuleDesc);
            if (mo + sizeof(ModuleDesc) > cont.size()) break;
            ModuleDesc m{};
            std::memcpy(&m, cont.data() + mo, sizeof(m));
            if (m.imageId != kImageId) continue;
            const bool haveStr = (m.stringTableOffset != 0 && m.stringCount != 0 &&
                m.strRefOffset > m.stringTableOffset && m.strRefOffset <= cont.size());
            if (!haveStr) break;
            stringCount = m.stringCount;
            const uint8_t* sp = cont.data() + m.stringTableOffset + 4;
            const uint8_t* slim = cont.data() + m.strRefOffset;
            bool ok = true;
            for (uint32_t i = 0; i < m.stringCount; ++i) {
                const size_t maxLen = static_cast<size_t>(slim - sp);
                if (maxLen == 0) { ok = false; break; }
                const size_t len = strnlen(reinterpret_cast<const char*>(sp), maxLen);
                if (len >= maxLen) { ok = false; break; }
                strs.emplace_back(reinterpret_cast<const char*>(sp), len);
                sp += len + 1;
            }
            if (!ok) { strs.clear(); break; }
            // strRefs：按符号顺序 <I nRefs> + nRefs*<I idx>
            size_t cur3 = m.strRefOffset;
            for (uint32_t i = 0; i < m.symbolCount; ++i) {
                std::vector<uint32_t> refs;
                if (cur3 + 4 <= cont.size()) {
                    uint32_t nr = 0;
                    std::memcpy(&nr, cont.data() + cur3, 4);
                    cur3 += 4;
                    if (nr <= 8192 && cur3 + static_cast<uint64_t>(nr) * 4 <= cont.size()) {
                        for (uint32_t k = 0; k < nr; ++k) {
                            uint32_t idx = 0;
                            std::memcpy(&idx, cont.data() + cur3 + k * 4, 4);
                            refs.push_back(idx);
                        }
                        cur3 += static_cast<uint64_t>(nr) * 4;
                    }
                }
                symStrRefs.push_back(std::move(refs));
            }
            break;
        }
        if (!strs.empty() && !symStrRefs.empty()) {
            const std::vector<uint8_t> img = ImageOf(B);
            // 1) 新映像里每个字符串的所有出现位置
            // 单趟扫 .rdata，用"内容哈希"认出我们关心的字符串。
            // 之前是"每个字符串各扫一遍全映像"——2 万串 × 57MB，直接跑死。
            std::unordered_map<std::string, std::vector<uint32_t>> strSites;
            {
                std::unordered_map<uint64_t, std::string> want;
                for (const std::string& s : strs) {
                    const std::string ns = NormBuildPath(s);
                    if (ns.size() < 6 || ns.size() > 128) continue;
                    uint64_t h = 0xcbf29ce484222325ull;
                    for (unsigned char c : ns) { h ^= c; h *= 0x100000001b3ull; }
                    want.emplace(h, ns);
                }
                const Section* rd7 = nullptr;
                for (const Section& s : B.secs) if (std::strncmp(s.name, ".rdata", 6) == 0) rd7 = &s;
                if (rd7 != nullptr && !want.empty()) {
                    const uint32_t lo = rd7->va;
                    const uint32_t hi = rd7->va + (rd7->vsize < rd7->rawsize ? rd7->vsize : rd7->rawsize);
                    for (uint32_t p = lo; p < hi; ++p) {
                        if (img[p] == 0) continue;
                        if (p > lo && img[p - 1] != 0) continue;    // 只从串首开始
                        size_t e2 = p;
                        while (e2 < hi && img[e2] != 0 && e2 - p <= 128) ++e2;
                        if (e2 >= hi || img[e2] != 0) continue;
                        const size_t len = e2 - p;
                        if (len < 6 || len > 128) continue;
                        const std::string cand = NormBuildPath(
                            std::string(reinterpret_cast<const char*>(img.data() + p), len));
                        if (cand.size() < 6 || cand.size() > 128) continue;
                        uint64_t h = 0xcbf29ce484222325ull;
                        for (unsigned char c : cand) { h ^= c; h *= 0x100000001b3ull; }
                        const auto itw = want.find(h);
                        if (itw == want.end()) continue;
                        if (itw->second != cand) continue;
                        auto& vec = strSites[itw->second];
                        if (vec.size() < 8) vec.push_back(p);
                    }
                }
            }
            // 2) .text 里的 rip 相对引用：目标 RVA -> 指令 RVA 列表
            // 必须用真正的指令解码。只按固定字节模式匹配会漏掉 SSE 载入
            // （0F 28 05 / 66 0F 6F 05 这类首字节不是 48/4C），于是出现"假唯一"。
            std::unordered_map<uint32_t, std::vector<uint32_t>> refs7;
            {
                const Section* tx = nullptr;
                for (const Section& s : B.secs) if (std::strncmp(s.name, ".text", 5) == 0) tx = &s;
                if (tx != nullptr) {
                    const uint32_t lo = tx->va;
                    const uint32_t hi = tx->va + (tx->vsize < tx->rawsize ? tx->vsize : tx->rawsize);
                    uint32_t off = lo;
                    while (off + 16 <= hi) {
                        hde64s hs;
                        const unsigned int len = hde64_disasm(img.data() + off, &hs);
                        if (len == 0 || (hs.flags & F_ERROR) || off + len > hi) { ++off; continue; }
                        if ((hs.flags & F_DISP32) && hs.modrm_mod == 0 && !(hs.flags & F_SIB) &&
                            hs.modrm_rm == 5) {
                            size_t immBytes = 0;
                            if (hs.flags & F_IMM64) immBytes = 8;
                            else if (hs.flags & F_IMM32) immBytes = 4;
                            else if (hs.flags & F_IMM16) immBytes = 2;
                            else if (hs.flags & F_IMM8) immBytes = 1;
                            if (len >= immBytes + 4) {
                                const size_t dispOff = len - immBytes - 4;
                                int32_t disp = 0;
                                std::memcpy(&disp, img.data() + off + dispOff, 4);
                                const uint32_t tgt = static_cast<uint32_t>(
                                    static_cast<int64_t>(off) + len + disp);
                                refs7[tgt].push_back(off);
                            }
                        }
                        off += len;
                    }
                }
            }
            // 宿主：站点落在 pdata 函数内就是该函数（newT 已折叠，begin 即主入口）；
            // 否则站点自身与"跳过填充后的起点"都作为候选。
            // 候选函数起点的全集：pdata 起点 + 所有"跳过 CC/90 填充后的位置"。
            // 叶子函数不在 pdata 里，只能靠后者；先前我直接把指令地址当宿主，
            // 于是拿一条指令去和函数头 AOB 比对，必然全灭（诊断里 site=0x500D3 这种）。
            std::vector<uint32_t> startList;
            {
                startList.reserve(m + 4096);
                for (const Sig& e2 : newT) startList.push_back(e2.begin);
                const Section* tx2 = nullptr;
                for (const Section& s : B.secs) if (std::strncmp(s.name, ".text", 5) == 0) tx2 = &s;
                if (tx2 != nullptr) {
                    const uint32_t lo = tx2->va + 1;
                    const uint32_t hi = tx2->va + (tx2->vsize < tx2->rawsize ? tx2->vsize : tx2->rawsize);
                    for (uint32_t p = lo; p < hi; ++p) {
                        const uint8_t prev = img[p - 1];
                        if ((prev == 0xCC || prev == 0x90) && img[p] != 0xCC && img[p] != 0x90) {
                            startList.push_back(p);
                        }
                    }
                }
                std::sort(startList.begin(), startList.end());
                startList.erase(std::unique(startList.begin(), startList.end()), startList.end());
            }
            // 宿主：站点所在的 pdata 函数；否则取站点之前最近的可信起点（距离受限）。
            auto hostOf = [&](uint32_t site, std::unordered_set<uint32_t>& outHosts) {
                const auto itb = std::upper_bound(newT.begin(), newT.end(), site,
                    [](uint32_t v, const Sig& e) { return v < e.begin; });
                if (itb != newT.begin()) {
                    const Sig& pe2 = *(itb - 1);
                    if (static_cast<uint64_t>(pe2.begin) + pe2.size > site) {
                        outHosts.insert(pe2.begin);
                        return;
                    }
                }
                const auto its = std::upper_bound(startList.begin(), startList.end(), site);
                if (its != startList.begin()) {
                    const uint32_t cand = *(its - 1);
                    if (site - cand <= 4096) { outHosts.insert(cand); return; }
                }
                outHosts.insert(site);
            };
            // 3) 逐叶子取交集
            // 只排除"已经被占用"的新函数（已映射/已恢复），而不是所有函数起点——
            // 把所有 pdata 起点都算作占用，会让候选恒为空（这一版第一次跑就是 0）。
            std::unordered_set<uint32_t> claimedRva;
            for (size_t i = 0; i < n; ++i) {
                if (mapping[i] != UINT32_MAX && mapping[i] < m) claimedRva.insert(newT[mapping[i]].begin);
            }
            for (const auto& kv : leafMap) claimedRva.insert(kv.second);
            // 符号顺序 -> old_rva（与 symStrRefs 同序）
            std::vector<uint32_t> symRva;
            std::vector<uint8_t> symKind;
            for (uint32_t mi = 0; mi < ch.moduleCount; ++mi) {
                const uint64_t mo = static_cast<uint64_t>(ch.moduleTableOffset) +
                    static_cast<uint64_t>(mi) * sizeof(ModuleDesc);
                if (mo + sizeof(ModuleDesc) > cont.size()) break;
                ModuleDesc m{};
                std::memcpy(&m, cont.data() + mo, sizeof(m));
                if (m.imageId != kImageId) continue;
                for (uint32_t i = 0; i < m.symbolCount; ++i) {
                    const uint64_t so = static_cast<uint64_t>(m.symbolOffset) +
                        static_cast<uint64_t>(i) * sizeof(SymbolEntry);
                    if (so + sizeof(SymbolEntry) > cont.size()) break;
                    SymbolEntry s{};
                    std::memcpy(&s, cont.data() + so, sizeof(s));
                    symRva.push_back(s.old_rva);
                    symKind.push_back(s.kind);
                }
                break;
            }
            std::unordered_set<uint32_t> pdataRva;
            std::unordered_map<uint32_t, size_t> mapIdxOfRva;
            for (size_t i = 0; i < n; ++i) {
                pdataRva.insert(oldT[i].begin);
                mapIdxOfRva.emplace(oldT[i].begin, i);
            }

            // AOB 字节确认用的指纹表（与 loader 同口径：mask=0xFF 的字节必须一致，
            // 通配位跳过；滑窗条目按 windowOffset 对齐到候选函数内部）。
            std::unordered_map<uint32_t, AobInfo> aobV;
            std::vector<uint8_t> aobVData;
            LoadAob(cont, kImageId, aobV, aobVData);
            auto verifyAt = [&](uint32_t oldRva, uint32_t site) -> bool {
                const auto ita = aobV.find(oldRva);
                if (ita == aobV.end()) return true;          // 无指纹：不做字节确认
                const AobInfo& inf = ita->second;
                if (inf.bodySize < 4) return true;
                if (inf.dataOffset + static_cast<size_t>(inf.bodySize) * 2 > aobVData.size())
                    return true;
                // 与 loader 的 verifyAt 一致：直接从候选函数起点比对（AOB 的掩码已覆盖窗口偏移），
                // 不再额外加 windowOffset——加了会整体错位，导致 375 条候选全部验不过。
                const uint64_t at = static_cast<uint64_t>(site);
                if (at + inf.bodySize > B.sizeOfImage) return false;
                const uint8_t* body = aobVData.data() + inf.dataOffset;
                const uint8_t* mask = body + inf.bodySize;
                for (size_t k = 0; k < inf.bodySize; ++k) {
                    if (mask[k] == 0xFF && img[at + k] != body[k]) return false;
                }
                return true;
            };

            size_t dbgHaveAob = 0, dbgOk = 0;
            std::unordered_set<uint32_t> candSet, setTmp;
            for (size_t si = 0; si < symRva.size() && si < symStrRefs.size(); ++si) {
                if (symKind[si] != 0) continue;
                const uint32_t oldRva = symRva[si];
                // 与 loader 对齐：这里只跳过"已经解决"的（已匹配 / 已在 leafMap），
                // 不按 pdata 与否区分。pdata 函数同样可能有唯一字符串证据；
                // 结果写进 leafMap，后面若被段内配对占了位置，由内容证据覆盖那一步纠正。
                if (leafMap.count(oldRva)) continue;
                if (pdataRva.count(oldRva)) {
                    const auto itm = mapIdxOfRva.find(oldRva);
                    if (itm != mapIdxOfRva.end() && mapping[itm->second] != UINT32_MAX) continue;
                }
                const std::vector<uint32_t>& refs = symStrRefs[si];
                if (refs.empty()) continue;
                // 与 loader 一致：每条字符串给出一个宿主集合，跨字符串取【交集】；
                // 交集为空不直接放弃，退到"多数票"（>=2 票且 >=2/3），那一档必须过 AOB。
                std::vector<std::unordered_set<uint32_t>> perStr;
                bool firstStr = true;
                for (uint32_t ri : refs) {
                    if (ri >= strs.size()) continue;
                    const auto its = strSites.find(NormBuildPath(strs[ri]));
                    if (its == strSites.end()) continue;
                    setTmp.clear();
                    for (uint32_t site : its->second) {
                        const auto itf = refs7.find(site);
                        if (itf == refs7.end()) continue;
                        for (uint32_t s2 : itf->second) {
                            std::unordered_set<uint32_t> hs;
                            hostOf(s2, hs);
                            for (uint32_t h : hs) if (!claimedRva.count(h)) setTmp.insert(h);
                        }
                    }
                    if (setTmp.empty()) continue;      // 该串无直接引用，不构成约束
                    perStr.push_back(setTmp);
                    if (firstStr) { candSet = setTmp; firstStr = false; }
                    else {
                        for (auto it2 = candSet.begin(); it2 != candSet.end();) {
                            if (setTmp.count(*it2) == 0) it2 = candSet.erase(it2); else ++it2;
                        }
                    }
                    if (candSet.empty()) break;
                }
                if (firstStr) continue;
                if (candSet.empty()) {
                    // 多数票兜底：至少 2 票、且支持率 >= 2/3
                    std::unordered_map<uint32_t, int> votes;
                    for (const auto& st2 : perStr) for (uint32_t h : st2) ++votes[h];
                    int best = 0; uint32_t only2 = 0; size_t tie = 0;
                    for (const auto& kv2 : votes) {
                        if (kv2.second > best) { best = kv2.second; only2 = kv2.first; tie = 1; }
                        else if (kv2.second == best && kv2.first != only2) ++tie;
                    }
                    if (tie != 1 || best < 2) continue;
                    if (static_cast<size_t>(best) * 3 < perStr.size() * 2) continue;
                    // 这一档比"交集唯一"弱，必须过 AOB 字节确认，不能省。
                    if (!verifyAt(oldRva, only2) || aobV.find(oldRva) == aobV.end()) continue;
                    candSet.clear();
                    candSet.insert(only2);
                }
                if (candSet.size() != 1) continue;
                // 交集唯一是强证据（多条字符串共同指向同一个人），AOB 是中等证据，
                // 不能反过来否决它——AOB 掩码对跳转表/数据引用会通配不全，假阴性并不罕见。
                // AOB 只在上面的"多候选筛选"和"多数票兜底"两档里用。
                if (aobV.find(oldRva) != aobV.end()) ++dbgHaveAob;
                const uint32_t pick = *candSet.begin();
                if (leafMap.emplace(oldRva, pick).second) {
                    claimedRva.insert(pick);
                    ++v7;
                }
            }
            std::printf("[v7] string-based leaf recovered %zu (有 AOB 指纹 %zu)\n",
                v7, dbgHaveAob);
            std::printf("[v7] 字符串池 %zu 条，可定位串 %zu，引用索引 %zu\n",
                strs.size(), strSites.size(), refs7.size());
        }
    }
        return v7;
    };
    size_t v7 = runStringStage();

    if (std::getenv("MATCH_TR") != nullptr) { for (size_t i9 = 0; i9 < n; ++i9) if (oldT[i9].begin == (uint32_t)strtoul(std::getenv("MATCH_TR"), nullptr, 0) && mapping[i9] != UINT32_MAX) std::printf("[tr] e -> 0x%X conf=%d\n", newT[mapping[i9]].begin, conf[i9]); }
    // ---- v6/v8：基于 vices 的反推（设计内）----
    // vices 记录每条直接 call：callIndex（函数体内第几条 call）+ calleeIdx（被调函数）。
    //   caller 方向：我的调用者若都已映射，则"新侧被同一批调用者调用的函数"就是我；
    //   callee 方向：我调用的函数若都已映射，则"新侧第 callIndex 条 call 指向同一目标"的就是我。
    const auto runPropagation = [&]() -> size_t {
        size_t v6 = 0, v8 = 0, v8checked = 0, v8ok = 0;
        (void)v6; (void)v8checked; (void)v8ok;
        const std::vector<uint8_t> imgVF = ImageOf(B);
        if (!cont.empty()) {
        std::unordered_map<uint32_t, AobInfo> aobV2;
        std::vector<uint8_t> aobV2Data;
        std::vector<uint32_t> orderV;
        std::vector<std::vector<VicePair>> vicesV;
        if (LoadAob(cont, kImageId, aobV2, aobV2Data, &orderV, &vicesV)) {
            const size_t AV = orderV.size();
            std::unordered_map<uint32_t, uint32_t> aobIdxV;
            for (uint32_t i = 0; i < AV; ++i) aobIdxV.emplace(orderV[i], i);
            std::unordered_map<uint32_t, uint32_t> pdataIdxV;
            for (size_t i = 0; i < n; ++i) pdataIdxV.emplace(oldT[i].begin, static_cast<uint32_t>(i));

            std::vector<std::vector<uint32_t>> callersOf(AV);
            for (uint32_t i = 0; i < AV && i < vicesV.size(); ++i) {
                for (const VicePair& vp : vicesV[i]) {
                    if (vp.calleeIdx < AV && vp.calleeIdx != i) callersOf[vp.calleeIdx].push_back(i);
                }
            }
            // 新侧每个函数的 E8 目标（按出现顺序）
            std::unordered_map<uint32_t, std::vector<uint32_t>> tgCache;
            auto targetsOf = [&](uint32_t ni) -> const std::vector<uint32_t>& {
                auto itc = tgCache.find(ni);
                if (itc != tgCache.end()) return itc->second;
                std::vector<uint32_t> tg;
                const Sig& ne = newT[ni];
                uint64_t endRva = static_cast<uint64_t>(ne.begin) + ne.size;
                if (endRva > B.sizeOfImage) endRva = B.sizeOfImage;
                for (uint64_t va = ne.begin; va + 5 <= endRva; ++va) {
                    const uint8_t* pp = RvaToPtr(B, static_cast<uint32_t>(va), 5);
                    if (pp == nullptr || pp[0] != 0xE8) continue;
                    int32_t rel = 0;
                    std::memcpy(&rel, pp + 1, 4);
                    const int64_t t = static_cast<int64_t>(va) + 5 + rel;
                    if (t <= 0 || t >= static_cast<int64_t>(B.sizeOfImage)) continue;
                    tg.push_back(static_cast<uint32_t>(t));
                }
                return tgCache.emplace(ni, std::move(tg)).first->second;
            };
            std::vector<char> usedV(m, 0);
            for (size_t i = 0; i < n; ++i) {
                if (mapping[i] != UINT32_MAX && mapping[i] < m) usedV[mapping[i]] = 1;
            }
            auto mappedRvaOf = [&](uint32_t oldRva) -> uint32_t {
                const auto lp = leafMap.find(oldRva);
                if (lp != leafMap.end()) return lp->second;
                const auto ip = pdataIdxV.find(oldRva);
                if (ip == pdataIdxV.end()) return UINT32_MAX;
                if (mapping[ip->second] == UINT32_MAX) return UINT32_MAX;
                return newT[mapping[ip->second]].begin;
            };

            // 新侧调用点计数：目标 RVA -> 全映像里指向它的 E8 条数。
            // 与旧侧口径对齐：旧侧的 callersOf 记录的是 vices 里指向它的条目数（调用点）。
            std::unordered_map<uint32_t, uint32_t> newCallSites;
            {
                const Section* tx6 = nullptr;
                for (const Section& sc : B.secs) if (std::strncmp(sc.name, ".text", 5) == 0) tx6 = &sc;
                if (tx6 != nullptr) {
                    const uint32_t lo6 = tx6->va;
                    const uint32_t hi6 = tx6->va + (tx6->vsize < tx6->rawsize ? tx6->vsize : tx6->rawsize);
                    const std::vector<uint8_t> im6 = ImageOf(B);
                    for (uint32_t va = lo6; va + 5 <= hi6; ++va) {
                        if (im6[va] != 0xE8) continue;
                        int32_t rel = 0;
                        std::memcpy(&rel, im6.data() + va + 1, 4);
                        const int64_t t = static_cast<int64_t>(va) + 5 + rel;
                        if (t <= 0 || t >= static_cast<int64_t>(B.sizeOfImage)) continue;
                        ++newCallSites[static_cast<uint32_t>(t)];
                    }
                }
            }

            // 传播前的字节闸：有 AOB 指纹就必须在新地址处通过比对，无指纹则放行。
            auto v8Verify = [&](uint32_t oldRva, uint32_t targetRva) -> bool {
                const auto itv = aobV2.find(oldRva);
                if (itv == aobV2.end()) return true;
                const AobInfo& inf = itv->second;
                if (inf.bodySize < 4) return true;
                const size_t sp2 = static_cast<size_t>(inf.bodySize) * 2;
                if (inf.dataOffset + sp2 > aobV2Data.size()) return true;
                const uint64_t at = static_cast<uint64_t>(targetRva) + inf.windowOffset;
                if (at + inf.bodySize > B.sizeOfImage) return false;
                const uint8_t* bd = aobV2Data.data() + inf.dataOffset;
                const uint8_t* mk = bd + inf.bodySize;
                for (size_t k = 0; k < inf.bodySize; ++k) {
                    if (mk[k] == 0xFF && imgVF[at + k] != bd[k]) return false;
                }
                return true;
            };

            // ---- v8：沿调用图向前传播（多轮，直到不再增长）----
            // 旧函数 F 已定位到 F'；F 的 vices 记录「第 k 条 call -> 被调 C」。
            // 那 F' 的第 k 条 E8 目标就是 C 的新地址——C 不必先匹配上。
            // 新定位出来的叶子自己也有 vices，可继续往下推（传递闭包）。
            std::unordered_set<uint32_t> covered;
            for (size_t i = 0; i < n; ++i) if (mapping[i] != UINT32_MAX) covered.insert(oldT[i].begin);
            for (const auto& kvL : leafMap) covered.insert(kvL.first);
            // 新侧有 pdata size 时优先用它；已匹配叶子用容器里的旧 size；
            // 都没有时用 HDE 推断到 ret/jmp/ud2/int3 或下一个 pdata 起点。
            // 不能一律用 4KB，否则会把后面函数的 call 也算进来，callIndex 漂移。
            std::unordered_map<uint32_t, uint32_t> sizeOfNewRva;
            for (const Sig& sN : newT) sizeOfNewRva.emplace(sN.begin, sN.size);
            const std::vector<uint8_t> imgCall = ImageOf(B);
            auto nextPdataBegin = [&](uint32_t rva) -> uint32_t {
                auto it = std::upper_bound(newT.begin(), newT.end(), rva,
                    [](uint32_t v, const Sig& s) { return v < s.begin; });
                return it == newT.end() ? B.sizeOfImage : it->begin;
            };
            auto inferEnd = [&](uint32_t rva) -> uint32_t {
                uint64_t cap = static_cast<uint64_t>(rva) + 4096;
                const uint32_t nb = nextPdataBegin(rva);
                if (nb > rva && nb < cap) cap = nb;
                if (cap > B.sizeOfImage) cap = B.sizeOfImage;
                uint64_t va = rva;
                while (va + 1 <= cap) {
                    hde64s hs;
                    const unsigned int len = hde64_disasm(imgCall.data() + va, &hs);
                    if ((hs.flags & F_ERROR) != 0 || len == 0 || len > 15) break;
                    if (va + len > cap) break;
                    const uint8_t op = imgCall[va];
                    const bool term = (op == 0xC3 || op == 0xC2 || op == 0xE9 ||
                                       op == 0xEB || op == 0xCC ||
                                       (op == 0x0F && va + 1 < cap && imgCall[va + 1] == 0x0B));
                    va += len;
                    if (term) return static_cast<uint32_t>(va);
                }
                return static_cast<uint32_t>(cap);
            };
            auto sizeForNew = [&](uint32_t rva, uint32_t oldRva) -> uint64_t {
                const auto itSz = sizeOfNewRva.find(rva);
                if (itSz != sizeOfNewRva.end()) return itSz->second;
                const auto itOld = oldSymbolSizes.find(oldRva);
                if (itOld != oldSymbolSizes.end() && itOld->second != 0) {
                    uint64_t end = static_cast<uint64_t>(rva) + itOld->second;
                    const uint32_t nb = nextPdataBegin(rva);
                    if (nb > rva && nb < end) end = nb;
                    if (end > B.sizeOfImage) end = B.sizeOfImage;
                    return end > rva ? end - rva : 0;
                }
                const uint32_t end = inferEnd(rva);
                return end > rva ? end - rva : 0;
            };
            std::unordered_map<uint32_t, std::vector<uint32_t>> callsAt;
            auto callsAtRva = [&](uint32_t rva, uint32_t oldRva) -> const std::vector<uint32_t>& {
                auto itc = callsAt.find(rva);
                if (itc != callsAt.end()) return itc->second;
                std::vector<uint32_t> tg;
                uint64_t limit = static_cast<uint64_t>(rva) + sizeForNew(rva, oldRva);
                if (limit > B.sizeOfImage) limit = B.sizeOfImage;
                // 必须逐条解码，不能按字节找 0xE8：容器构建期用 HDE 解码，
                // callIndex 只对"真正的 call 指令"计数；字节粗扫会把 lea 的
                // disp32 里那个 0xE8 也算成一条 call（实测 lea r8 取字符串
                // 常量的那条指令里就有一个），两边的序号从这里开始整体错位。
                uint64_t va = rva;
                while (va + 5 <= limit) {
                    hde64s hs;
                    const unsigned int len = hde64_disasm(imgCall.data() + va, &hs);
                    if ((hs.flags & F_ERROR) != 0 || len == 0 || len > 15) break;
                    if (va + len > limit) break;
                    if (len == 5 && imgCall[va] == 0xE8) {
                        int32_t rel = 0;
                        std::memcpy(&rel, imgCall.data() + va + 1, 4);
                        const int64_t t = static_cast<int64_t>(va) + 5 + rel;
                        if (t > 0 && t < static_cast<int64_t>(B.sizeOfImage))
                            tg.push_back(static_cast<uint32_t>(t));
                    }
                    va += len;
                }
                return callsAt.emplace(rva, std::move(tg)).first->second;
            };
            // lea 边：函数体内第 n 条 lea r64,[rip+disp32] 的目标（取函数地址）
            std::unordered_map<uint32_t, std::vector<uint32_t>> leasAt;
            auto leasAtRva = [&](uint32_t rva, uint32_t oldRva) -> const std::vector<uint32_t>& {
                auto itl = leasAt.find(rva);
                if (itl != leasAt.end()) return itl->second;
                std::vector<uint32_t> tg;
                uint64_t limit = static_cast<uint64_t>(rva) + sizeForNew(rva, oldRva);
                if (limit > B.sizeOfImage) limit = B.sizeOfImage;
                for (uint64_t va = rva; va + 7 <= limit; ++va) {
                    const uint8_t* pp = RvaToPtr(B, static_cast<uint32_t>(va), 7);
                    if (pp == nullptr) continue;
                    if ((pp[0] != 0x48 && pp[0] != 0x4C) || pp[1] != 0x8D ||
                        (pp[2] & 0xC7) != 0x05) continue;
                    int32_t disp = 0;
                    std::memcpy(&disp, pp + 3, 4);
                    const int64_t t = static_cast<int64_t>(va) + 7 + disp;
                    if (t <= 0 || t >= static_cast<int64_t>(B.sizeOfImage)) continue;
                    tg.push_back(static_cast<uint32_t>(t));
                }
                return leasAt.emplace(rva, std::move(tg)).first->second;
            };
            std::vector<std::pair<uint32_t, uint32_t>> work;
            work.reserve(n + 8192);
            for (size_t i = 0; i < n; ++i) {
                if (mapping[i] == UINT32_MAX) continue;
                work.emplace_back(oldT[i].begin, newT[mapping[i]].begin);
            }
            for (const auto& kvL : leafMap) work.emplace_back(kvL.first, kvL.second);
            std::unordered_set<uint32_t> expanded;
            for (size_t round = 0; round < 8 && !work.empty(); ++round) {
                std::vector<std::pair<uint32_t, uint32_t>> next;
                size_t addedThisRound = 0;
                for (const auto& pr : work) {
                    if (!expanded.insert(pr.first).second) continue;
                    const auto ai2 = aobIdxV.find(pr.first);
                    if (ai2 == aobIdxV.end() || ai2->second >= vicesV.size()) continue;
                    const std::vector<VicePair>& vs2 = vicesV[ai2->second];
                    if (vs2.empty()) continue;
                    const std::vector<uint32_t>& tg2 = callsAtRva(pr.second, pr.first);
                    const std::vector<uint32_t>& lg2 = leasAtRva(pr.second, pr.first);
                    if (tg2.empty() && lg2.empty()) continue;
                    for (const VicePair& vp : vs2) {
                        const uint32_t raw = vp.callIndex;
                        const bool isLea = (raw & 0x80000000u) != 0;
                        const uint32_t idx2 = raw & 0x7FFFFFFFu;
                        const std::vector<uint32_t>& cur2 = isLea ? lg2 : tg2;
                        if (idx2 == 0 || idx2 > cur2.size()) continue;
                        if (vp.calleeIdx >= AV) continue;
                        const uint32_t oldCallee = orderV[vp.calleeIdx];
                        if (covered.count(oldCallee)) continue;
                        const uint32_t t = cur2[idx2 - 1];
                        if (!v8Verify(oldCallee, t)) continue;
                        if (leafMap.emplace(oldCallee, t).second) {
                            covered.insert(oldCallee);
                            next.emplace_back(oldCallee, t);
                            ++v8;
                            ++addedThisRound;
                            (void)round;   // 置信度按轮次：前 3 轮=强，之后=中（见下）
                        }
                    }
                }
                if (addedThisRound != 0) {
                    std::printf("[v8] 第 %zu 轮 +%zu\n", round + 1, addedThisRound);
                }
                work.swap(next);
            }
        }
    }
        return v8;
    };
    // v6 从传播阶段拆出：AOB 恢复之后运行，conf 降为 2。
    const auto runCallerRecovery = [&]() -> size_t {
        size_t v6 = 0;
        if (cont.empty()) return 0;
        std::unordered_map<uint32_t, AobInfo> aobC;
        std::vector<uint8_t> aobCData;
        std::vector<uint32_t> orderC;
        std::vector<std::vector<VicePair>> vicesC;
        if (!LoadAob(cont, kImageId, aobC, aobCData, &orderC, &vicesC)) {
            std::printf("[v6] AOB/vices load failed\n");
            return 0;
        }
        const size_t AV = orderC.size();
        if (AV == 0) return 0;
        std::unordered_map<uint32_t, uint32_t> aobIdxC;
        aobIdxC.reserve(AV * 2);
        for (uint32_t i = 0; i < AV; ++i) aobIdxC.emplace(orderC[i], i);
        std::unordered_map<uint32_t, uint32_t> pdataIdxC;
        pdataIdxC.reserve(n * 2);
        for (size_t i = 0; i < n; ++i) pdataIdxC.emplace(oldT[i].begin, static_cast<uint32_t>(i));

        std::vector<std::vector<uint32_t>> callersOf(AV);
        for (uint32_t i = 0; i < AV && i < vicesC.size(); ++i) {
            for (const VicePair& vp : vicesC[i]) {
                if (vp.calleeIdx < AV && vp.calleeIdx != i) callersOf[vp.calleeIdx].push_back(i);
            }
        }

        std::unordered_map<uint32_t, std::vector<uint32_t>> tgCache;
        auto targetsOf = [&](uint32_t ni) -> const std::vector<uint32_t>& {
            const auto itc = tgCache.find(ni);
            if (itc != tgCache.end()) return itc->second;
            std::vector<uint32_t> tg;
            const Sig& ne = newT[ni];
            uint64_t endRva = static_cast<uint64_t>(ne.begin) + ne.size;
            if (endRva > B.sizeOfImage) endRva = B.sizeOfImage;
            for (uint64_t va = ne.begin; va + 5 <= endRva; ++va) {
                const uint8_t* pp = RvaToPtr(B, static_cast<uint32_t>(va), 5);
                if (pp == nullptr || pp[0] != 0xE8) continue;
                int32_t rel = 0;
                std::memcpy(&rel, pp + 1, 4);
                const int64_t t = static_cast<int64_t>(va) + 5 + rel;
                if (t <= 0 || t >= static_cast<int64_t>(B.sizeOfImage)) continue;
                tg.push_back(static_cast<uint32_t>(t));
            }
            return tgCache.emplace(ni, std::move(tg)).first->second;
        };

        std::vector<char> usedV(m, 0);
        for (size_t i = 0; i < n; ++i) {
            if (mapping[i] != UINT32_MAX && mapping[i] < m) usedV[mapping[i]] = 1;
        }

        // 新侧调用点计数：目标 RVA -> 全 .text 中指向它的 E8 条数。
        std::unordered_map<uint32_t, uint32_t> newCallSites;
        {
            const Section* tx6 = nullptr;
            for (const Section& sc : B.secs) if (std::strncmp(sc.name, ".text", 5) == 0) tx6 = &sc;
            if (tx6 != nullptr) {
                const uint32_t lo6 = tx6->va;
                const uint32_t hi6 = tx6->va + (tx6->vsize < tx6->rawsize ? tx6->vsize : tx6->rawsize);
                const std::vector<uint8_t> im6 = ImageOf(B);
                for (uint32_t va = lo6; va + 5 <= hi6; ++va) {
                    if (im6[va] != 0xE8) continue;
                    int32_t rel = 0;
                    std::memcpy(&rel, im6.data() + va + 1, 4);
                    const int64_t t = static_cast<int64_t>(va) + 5 + rel;
                    if (t <= 0 || t >= static_cast<int64_t>(B.sizeOfImage)) continue;
                    ++newCallSites[static_cast<uint32_t>(t)];
                }
            }
        }

        std::unordered_set<uint32_t> inter6, cur6;
        for (size_t i = 0; i < n; ++i) {
            if (mapping[i] != UINT32_MAX) continue;
            const auto ait = aobIdxC.find(oldT[i].begin);
            if (ait == aobIdxC.end()) continue;
            const std::vector<uint32_t>& C = callersOf[ait->second];
            if (C.empty() || C.size() > 64) continue;
            std::vector<uint32_t> Cm;
            Cm.reserve(C.size());
            for (uint32_t c : C) {
                const auto pit = pdataIdxC.find(orderC[c]);
                if (pit == pdataIdxC.end()) continue;
                if (mapping[pit->second] == UINT32_MAX) continue;
                Cm.push_back(c);
            }
            if (Cm.empty()) continue;
            const size_t oldCallerCount = C.size();
            inter6.clear();
            bool first6 = true;
            for (uint32_t c : Cm) {
                const uint32_t ni = mapping[pdataIdxC[orderC[c]]];
                if (ni >= m) { first6 = false; break; }
                const std::vector<uint32_t>& tg = targetsOf(ni);
                cur6.clear();
                cur6.insert(tg.begin(), tg.end());
                if (first6) { inter6 = cur6; first6 = false; }
                else {
                    for (auto it2 = inter6.begin(); it2 != inter6.end();) {
                        if (cur6.count(*it2) == 0) it2 = inter6.erase(it2); else ++it2;
                    }
                }
                if (inter6.empty()) break;
            }
            if (first6 || inter6.empty()) continue;
            size_t pick6 = SIZE_MAX, cnt6 = 0;
            for (uint32_t t : inter6) {
                const auto lb = std::lower_bound(newT.begin(), newT.end(), t,
                    [](const Sig& e2, uint32_t v) { return e2.begin < v; });
                if (lb == newT.end() || lb->begin != t) continue;
                const size_t ni2 = static_cast<size_t>(lb - newT.begin());
                if (usedV[ni2]) continue;
                const auto itCnt = newCallSites.find(t);
                const size_t newSites = (itCnt == newCallSites.end()) ? 0 : itCnt->second;
                if (newSites != oldCallerCount) continue;
                pick6 = ni2;
                if (++cnt6 > 1) break;
            }
            if (cnt6 != 1) continue;
            mapping[i] = static_cast<uint32_t>(pick6);
            conf[i] = 2;                 // caller-side -> 中
            usedV[pick6] = 1;
            ++v6;
        }
        std::printf("[v6] caller-side recovered %zu (conf=2)\n", v6);
        return v6;
    };

    size_t v8 = runPropagation();

    // ---- 内容恢复：AOB 优先，head 只补无 AOB 的条目 ----
    v3 = runAobRecovery();
    if (std::getenv("MATCH_HH_EARLY") == nullptr && std::getenv("MATCH_NO_HH") == nullptr) {
        recovered = runHeadRecovery();
    }
    // v6 拆出传播阶段：AOB 先占槽，caller-side 只补剩下的空位，置信度降为 2。
    const size_t v6Caller = runCallerRecovery();
    (void)v6Caller;
    if (std::getenv("MATCH_TR") != nullptr) { for (size_t i9 = 0; i9 < n; ++i9) if (oldT[i9].begin == (uint32_t)strtoul(std::getenv("MATCH_TR"), nullptr, 0) && mapping[i9] != UINT32_MAX) std::printf("[tr] c -> 0x%X conf=%d\n", newT[mapping[i9]].begin, conf[i9]); }
    if (std::getenv("MATCH_FILL_EARLY") != nullptr) {
        fillAll();
    }
    if (std::getenv("MATCH_TR") != nullptr) { for (size_t i9 = 0; i9 < n; ++i9) if (oldT[i9].begin == (uint32_t)strtoul(std::getenv("MATCH_TR"), nullptr, 0) && mapping[i9] != UINT32_MAX) std::printf("[tr] b -> 0x%X conf=%d\n", newT[mapping[i9]].begin, conf[i9]); }

    // ---- v4：叶子 AOB 单趟索引 ----
    // 运行时把「每个条目扫一遍映像」改成「扫一遍映像、查所有条目」：
    //   1) 所有待救条目的种子（最长连续必配段的前 8 字节）建索引；
    //   2) 在连续映像上滑窗，每字节查一次索引；
    //   3) 命中唯一（且起点像真函数起点）才采用。
    // 6~7 字节种子进不了 8 字节索引，走逐条目 memchr 旁路。
    size_t v4 = 0;
    if (!cont.empty() && !aobByRva.empty()) {
        const std::vector<uint8_t> img = ImageOf(B);
        std::unordered_set<uint32_t> claimed;
        for (size_t i = 0; i < n; ++i) {
            if (mapping[i] != UINT32_MAX && mapping[i] < m) claimed.insert(newT[mapping[i]].begin);
        }
        auto isPlausibleStart = [&](uint32_t rva) -> bool {
            if (rva == 0 || rva >= B.sizeOfImage) return false;
            const uint8_t prev = img[rva - 1];
            if (prev == 0xCC || prev == 0x90) return true;
            const auto it2 = std::lower_bound(newT.begin(), newT.end(), rva,
                [](const Sig& s, uint32_t v) { return s.begin < v; });
            return it2 != newT.end() && it2->begin == rva;
        };

        struct Pending {
            uint32_t rva = 0; const AobInfo* info = nullptr;
            const uint8_t* body = nullptr; const uint8_t* mask = nullptr;
            uint32_t seedStart = 0, useSeed = 0, hits = 0, foundRva = 0;
        };
        std::vector<Pending> pending, shortPending;
        std::unordered_multimap<uint64_t, uint32_t> seedIndex;

        for (const auto& kv : aobByRva) {
            const uint32_t rva = kv.first;
            const AobInfo& info = kv.second;
            const size_t span = static_cast<size_t>(info.bodySize) * 2;
            if (info.bodySize == 0 || info.dataOffset + span > aobData.size()) continue;
            // 已映射的直接跳过（保护可信结果）
            const auto itIdx = std::lower_bound(oldT.begin(), oldT.end(), rva,
                [](const Sig& s, uint32_t v) { return s.begin < v; });
            if (itIdx != oldT.end() && itIdx->begin == rva) {
                const size_t oi = static_cast<size_t>(itIdx - oldT.begin());
                if (oi < mapping.size() && mapping[oi] != UINT32_MAX) continue;
            }
            const uint8_t* body = aobData.data() + info.dataOffset;
            const uint8_t* mask = body + info.bodySize;
            size_t seedStart = 0, seedLen = 0;
            for (size_t k = 0; k < info.bodySize;) {
                if (mask[k]) {
                    size_t j2 = k;
                    while (j2 < info.bodySize && mask[j2]) ++j2;
                    if (j2 - k > seedLen) { seedStart = k; seedLen = j2 - k; }
                    k = j2;
                } else { ++k; }
            }
            if (seedLen < 6) continue;
            Pending pd;
            pd.rva = rva; pd.info = &info; pd.body = body; pd.mask = mask;
            pd.seedStart = static_cast<uint32_t>(seedStart);
            pd.useSeed = static_cast<uint32_t>(seedLen < 16 ? seedLen : 16);
            if (seedLen >= 8) {
                uint64_t key = 0;
                std::memcpy(&key, body + seedStart, 8);
                pending.push_back(pd);
                seedIndex.emplace(key, static_cast<uint32_t>(pending.size() - 1));
            } else {
                shortPending.push_back(pd);
            }
        }

        const size_t imgSize = img.size();
        if (!pending.empty()) {
            for (size_t p = 0; p + 8 <= imgSize; ++p) {
                uint64_t key = 0;
                std::memcpy(&key, img.data() + p, 8);
                const auto range = seedIndex.equal_range(key);
                if (range.first == range.second) continue;
                for (auto it2 = range.first; it2 != range.second; ++it2) {
                    Pending& pd = pending[it2->second];
                    if (pd.hits > 1) continue;
                    if (pd.useSeed > 8) {
                        if (p + pd.useSeed > imgSize) continue;
                        // 种子从 p 开始；要续比的是种子第 8 字节之后，两边都要 +8。
                        // 原来 img 侧漏了 +8，等于拿种子开头去比 body 的第 9 字节，
                        // 只要 seedLen>8 就必然失败，这类条目的 hits 永远是 0。
                        if (std::memcmp(img.data() + p + 8, pd.body + pd.seedStart + 8,
                                pd.useSeed - 8) != 0) continue;
                    }
                    const size_t cand = p - pd.seedStart;
                    if (cand + pd.info->bodySize > imgSize) continue;
                    bool ok = true;
                    for (size_t k = 0; k < pd.info->bodySize; ++k) {
                        if (pd.mask[k] && img[cand + k] != pd.body[k]) { ok = false; break; }
                    }
                    if (!ok) continue;
                    const int64_t st = static_cast<int64_t>(cand) -
                        static_cast<int64_t>(pd.info->windowOffset);
                    if (st < 0) continue;
                    pd.foundRva = static_cast<uint32_t>(st);
                    ++pd.hits;
                }
            }
        }
        for (Pending& pd : shortPending) {
            const uint8_t* seed = pd.body + pd.seedStart;
            size_t p = 0;
            while (p + pd.useSeed <= imgSize) {
                const void* hitp = std::memchr(img.data() + p, seed[0], imgSize - p - pd.useSeed + 1);
                if (hitp == nullptr) break;
                p = static_cast<size_t>(static_cast<const uint8_t*>(hitp) - img.data());
                if (std::memcmp(img.data() + p, seed, pd.useSeed) == 0) {
                    const size_t cand = p - pd.seedStart;
                    if (cand + pd.info->bodySize <= imgSize) {
                        bool ok = true;
                        for (size_t k = 0; k < pd.info->bodySize; ++k) {
                            if (pd.mask[k] && img[cand + k] != pd.body[k]) { ok = false; break; }
                        }
                        if (ok) {
                            const int64_t st = static_cast<int64_t>(cand) -
                                static_cast<int64_t>(pd.info->windowOffset);
                            if (st >= 0) {
                                pd.foundRva = static_cast<uint32_t>(st);
                                if (++pd.hits > 1) break;
                            }
                        }
                    }
                }
                ++p;
            }
        }

        size_t c0 = 0, c1 = 0, cMany = 0, cClaimed = 0, cNotPlausible = 0, cDup = 0;
        for (const Pending& pd : pending) {
            if (pd.hits == 0) { ++c0; continue; }
            if (pd.hits > 1) { ++cMany; continue; }
            ++c1;
            if (claimed.count(pd.foundRva)) ++cClaimed;
            else if (pd.info->windowOffset != 0 && !isPlausibleStart(pd.foundRva)) ++cNotPlausible;
        }
        std::printf("[v4] 诊断: 无命中 %zu / 唯一 %zu / 多命中 %zu；其中被占 %zu、起点不可信 %zu\n",
            c0, c1, cMany, cClaimed, cNotPlausible);
        auto accept = [&](const Pending& pd) {
            if (pd.hits != 1) return;
            const uint32_t found = pd.foundRva;
            if (claimed.count(found)) return;
            if (pd.info->windowOffset != 0 && !isPlausibleStart(found)) return;
            if (!leafMap.emplace(pd.rva, found).second) return;
            claimed.insert(found);
            ++v4;
        };
        for (const Pending& pd : pending) accept(pd);
        for (const Pending& pd : shortPending) accept(pd);
        std::printf("[v4] leaf-AOB recovered %zu (pending %zu + short %zu)\n",
            v4, pending.size(), shortPending.size());
    } else {
        std::printf("[v4] 跳过：缺少 AOB 数据\n");
    }



    // ---- 第二轮：叶子 AOB 之后，槽位占用变了 ----
    // 与 loader 同序：传播(深2) -> 字符串补漏 -> 传播(深2)。
    // 第一轮字符串因为"候选多于一个"放弃的条目，在更多槽位被占掉后可能收敛到唯一。
    {
        const size_t p2 = runPropagation();
        const size_t s2 = runStringStage();
        const size_t p3 = runPropagation();
        std::printf("[v8b] 第二轮：传播 %zu + 字符串补漏 %zu + 再传播 %zu\n", p2, s2, p3);
    }

    // ---- 段内单调配对（位置推断，最后一步）----
    // 只有这里之前仍然空着的槽位才允许被"按位次"填。运行时同序。
    if (fillLast && std::getenv("MATCH_FILL_EARLY") == nullptr) {
        // 备好"调用者数量"两份表：旧侧来自容器 vices，新侧扫一遍 .text 的 E8。
        {
            std::vector<uint32_t> orderTmp;
            std::unordered_map<uint32_t, AobInfo> aobTmp;
            std::vector<uint8_t> aobTmpData;
            std::vector<std::vector<VicePair>> vicesTmp;
            if (LoadAob(cont, kImageId, aobTmp, aobTmpData, &orderTmp, &vicesTmp)) {
                for (size_t i = 0; i < orderTmp.size() && i < vicesTmp.size(); ++i) {
                    for (const VicePair& vp : vicesTmp[i]) {
                        if (vp.callIndex & 0x80000000u) continue;
                        if (vp.calleeIdx < orderTmp.size()) ++g_oldCallerCnt[orderTmp[vp.calleeIdx]];
                    }
                }
            }
            for (uint32_t va = 0; va + 5 <= B.sizeOfImage; ++va) {
                const uint8_t* pp = RvaToPtr(B, va, 5);
                if (pp == nullptr || pp[0] != 0xE8) continue;
                int32_t rel = 0;
                std::memcpy(&rel, pp + 1, 4);
                const int64_t t2 = static_cast<int64_t>(va) + 5 + rel;
                if (t2 <= 0 || t2 >= static_cast<int64_t>(B.sizeOfImage)) continue;
                ++g_newCallerCnt[static_cast<uint32_t>(t2)];
            }
            g_useCallerCnt = !g_oldCallerCnt.empty() && std::getenv("MATCH_NO_CC") == nullptr;
        }
        size_t before = 0;
        for (uint32_t v : mapping) if (v != UINT32_MAX) ++before;
        fillAll();
        size_t after = 0;
        for (uint32_t v : mapping) if (v != UINT32_MAX) ++after;
        std::printf("[order] 段内配对补充 %zu 条（%zu -> %zu）\n", after - before, before, after);
    }

    // ---- late aobcheck：只查 conf=2/3，conf=1 锚点完全信任 ----
    // 按 AOB 的 windowOffset 对齐；旧实现漏了这一步，滑窗条目会错位。
    size_t aobRevokedLate = 0;
    if (!cont.empty() && std::getenv("MATCH_NO_AOBCHECK") == nullptr) {
        std::unordered_map<uint32_t, AobInfo> aobL;
        std::vector<uint8_t> aobLData;
        if (LoadAob(cont, kImageId, aobL, aobLData)) {
            const std::vector<uint8_t> imgL = ImageOf(B);
            for (size_t i = 0; i < n; ++i) {
                if (mapping[i] == UINT32_MAX) continue;
                if (conf[i] != 2 && conf[i] != 3) continue;
                const auto ita = aobL.find(oldT[i].begin);
                if (ita == aobL.end()) continue;
                const AobInfo& inf = ita->second;
                if (inf.bodySize < 4) continue;
                if (inf.dataOffset + static_cast<size_t>(inf.bodySize) * 2 > aobLData.size()) continue;
                const uint64_t at64 = static_cast<uint64_t>(newT[mapping[i]].begin) + inf.windowOffset;
                if (at64 + inf.bodySize > B.sizeOfImage) continue;
                const uint8_t* body = aobLData.data() + inf.dataOffset;
                const uint8_t* mask = body + inf.bodySize;
                bool ok = true;
                for (size_t k = 0; k < inf.bodySize; ++k) {
                    if (mask[k] && imgL[static_cast<size_t>(at64) + k] != body[k]) { ok = false; break; }
                }
                if (!ok) {
                    mapping[i] = UINT32_MAX;
                    conf[i] = 0;
                    ++aobRevokedLate;
                }
            }
        }
    }
    if (aobRevokedLate != 0) {
        std::printf("[aobcheck] late 撤销 %zu 条 conf=2/3 映射；重跑 AOB 恢复\n", aobRevokedLate);
        const size_t v3b = runAobRecovery();
        std::printf("[aobcheck] late 后 AOB 恢复补回 %zu 条\n", v3b);
    }

    // ---- 多候选消歧：用「被调集合」裁决（试验）----
    if (std::getenv("MATCH_TR") != nullptr) { for (size_t i9 = 0; i9 < n; ++i9) if (oldT[i9].begin == (uint32_t)strtoul(std::getenv("MATCH_TR"), nullptr, 0) && mapping[i9] != UINT32_MAX) std::printf("[tr] a -> 0x%X conf=%d\n", newT[mapping[i9]].begin, conf[i9]); }
    // 同尺寸、同展开信息的模板族，字节上分不开，但**调用的函数不同**。
    // 旧侧的调用关系来自容器 vices（构建期按精确函数边界记录），
    // 新侧候选的 call 目标用 pdata 的 size 精确扫描，再经反向映射译回旧 RVA 比对。
    // 规则：候选里只有 1 个与该函数的被调集合有交集 -> 采纳；否则放弃（fail-closed）。
    if (!cont.empty()) {
        std::unordered_map<uint32_t, AobInfo> aobV7;
        std::vector<uint8_t> aobV7Data;
        std::vector<uint32_t> orderV7;
        std::vector<std::vector<VicePair>> vicesV7;
        if (LoadAob(cont, kImageId, aobV7, aobV7Data, &orderV7, &vicesV7)) {
            const std::vector<uint8_t> imgZ = ImageOf(B);
            std::unordered_map<uint32_t, size_t> idxOfOld;
            idxOfOld.reserve(n * 2);
            for (size_t i = 0; i < n; ++i) idxOfOld.emplace(oldT[i].begin, i);
            // vices 按 AOB 表的下标索引（orderV7 的顺序），不是 pdata 下标
            std::unordered_map<uint32_t, uint32_t> aobIdxOf;
            aobIdxOf.reserve(orderV7.size() * 2);
            for (uint32_t i = 0; i < orderV7.size(); ++i) aobIdxOf.emplace(orderV7[i], i);
            // 反向映射：新 RVA -> 旧 RVA（只用强/中置信度，避免用猜测当证据）
            std::unordered_map<uint32_t, uint32_t> inv;
            inv.reserve(m * 2);
            for (size_t i = 0; i < n; ++i) {
                if (mapping[i] == UINT32_MAX) continue;
                if (conf[i] == 3) continue;
                inv.emplace(newT[mapping[i]].begin, oldT[i].begin);
            }
            // 新侧 8 字节种子索引（用于快速取 AOB 候选）
            std::unordered_map<uint64_t, std::vector<uint32_t>> bySeed7;
            bySeed7.reserve(m);
            for (size_t j = 0; j < m; ++j) {
                const Sig& e2 = newT[j];
                if (static_cast<uint64_t>(e2.begin) + 8 > B.sizeOfImage) continue;
                const uint8_t* pp = RvaToPtr(B, e2.begin, 8);
                if (pp == nullptr) continue;
                uint64_t k8 = 0;
                std::memcpy(&k8, pp, 8);
                bySeed7[k8].push_back(static_cast<uint32_t>(j));
            }
            std::vector<char> claimedZ(m, 0);
            for (size_t i = 0; i < n; ++i) {
                if (mapping[i] != UINT32_MAX && mapping[i] < m) claimedZ[mapping[i]] = 1;
            }
            const auto aobOk7 = [&](uint32_t oldRva, uint32_t at) -> bool {
                const auto ita = aobV7.find(oldRva);
                if (ita == aobV7.end()) return false;
                const AobInfo& inf = ita->second;
                if (inf.bodySize < 8) return false;
                if (inf.dataOffset + static_cast<size_t>(inf.bodySize) * 2 > aobV7Data.size()) return false;
                if (static_cast<uint64_t>(at) + inf.bodySize > B.sizeOfImage) return false;
                const uint8_t* body = aobV7Data.data() + inf.dataOffset;
                const uint8_t* mask = body + inf.bodySize;
                for (size_t k = 0; k < inf.bodySize; ++k) {
                    if (mask[k] && imgZ[at + k] != body[k]) return false;
                }
                return true;
            };
            const auto callsOf = [&](uint32_t rva, uint32_t size, std::vector<uint32_t>& out) {
                const uint64_t lim = static_cast<uint64_t>(rva) + size;
                for (uint64_t va = rva; va + 5 <= lim && va + 5 <= B.sizeOfImage; ++va) {
                    const uint8_t* pp = RvaToPtr(B, static_cast<uint32_t>(va), 5);
                    if (pp == nullptr || pp[0] != 0xE8) continue;
                    int32_t rel = 0;
                    std::memcpy(&rel, pp + 1, 4);
                    const int64_t t2 = static_cast<int64_t>(va) + 5 + rel;
                    if (t2 <= 0 || t2 >= static_cast<int64_t>(B.sizeOfImage)) continue;
                    out.push_back(static_cast<uint32_t>(t2));
                }
            };
            size_t picked = 0, tieLeft = 0;
            std::vector<uint32_t> callBuf;
            for (size_t i = 0; i < n; ++i) {
                const bool isFill = (mapping[i] != UINT32_MAX && conf[i] == 3);
                if (mapping[i] != UINT32_MAX && !isFill) continue;
                const uint32_t oldRva = oldT[i].begin;
                const auto itaIdx = aobIdxOf.find(oldRva);
                if (itaIdx == aobIdxOf.end() || itaIdx->second >= vicesV7.size()) continue;
                const std::vector<VicePair>* itv = &vicesV7[itaIdx->second];
                if (itv->empty()) continue;
                if (isFill && aobOk7(oldRva, newT[mapping[i]].begin)) continue;
                // 旧侧被调集合（只取 call 边，lea 不算"调用"）
                std::vector<uint32_t> oldCallees;
                for (const VicePair& vp : *itv) {
                    if (vp.callIndex & 0x80000000u) continue;
                    if (vp.calleeIdx < orderV7.size()) oldCallees.push_back(orderV7[vp.calleeIdx]);
                }
                if (oldCallees.empty()) continue;
                // AOB 候选
                const auto ita = aobV7.find(oldRva);
                if (ita == aobV7.end()) continue;
                const AobInfo& inf = ita->second;
                if (inf.bodySize < 8) continue;
                // 种子取旧函数开头 8 字节：掩码里未必有 8 字节连续必配位，
                // 但函数开头这 8 字节在字节相同的候选之间必然一致，足够做索引。
                const uint8_t* px = RvaToPtr(A, oldRva, 8);
                if (px == nullptr) continue;
                uint64_t seed = 0;
                std::memcpy(&seed, px, 8);
                const auto its2 = bySeed7.find(seed);
                if (its2 == bySeed7.end()) continue;
                long best = -1;
                size_t bestScore = 0, ties = 0;
                for (uint32_t j : its2->second) {
                    if (!aobOk7(oldRva, newT[j].begin)) continue;
                    callBuf.clear();
                    callsOf(newT[j].begin, newT[j].size, callBuf);
                    size_t score = 0;
                    for (uint32_t t2 : callBuf) {
                        const auto itx = inv.find(t2);
                        if (itx == inv.end()) continue;
                        for (uint32_t oc : oldCallees) {
                            if (oc == itx->second) { ++score; break; }
                        }
                    }
                    if (score > bestScore) { bestScore = score; best = static_cast<long>(j); ties = 1; }
                    else if (score == bestScore && score > 0) { ++ties; }
                }
                if (best < 0 || bestScore == 0) continue;
                if (ties != 1) { ++tieLeft; continue; }
                mapping[i] = static_cast<uint32_t>(best);
                conf[i] = 2;
                claimedZ[best] = 1;
                ++picked;
            }
            if (picked || tieLeft) {
                std::printf("[callee-pick] 裁决 %zu 条，多解 %zu 条\n", picked, tieLeft);
            }
        }
    }


    // ---- v5：vtable 定位 + 槽回填（严格照 loader 的 BuildVtableMap）----
    // loader 的 searchPtrs：只在 .rdata 里、8 字节对齐、逐位置比对**绝对地址**序列，
    // 且必须**恰好出现 1 次**才算命中。分级尝试：单 pdata 槽 -> 连续 pdata 槽组合
    // -> 单叶子槽 -> 连续叶子槽组合。
    size_t vtLocated = 0, vtBfPdata = 0, vtBfLeaf = 0, vtTotal = 0;
    if (!cont.empty()) {
        std::vector<VtInfo> vtables;
        if (LoadVtables(cont, kImageId, vtables)) {
            vtTotal = vtables.size();
            const std::vector<uint8_t> img = ImageOf(B);
            const uint64_t base = B.imageBase64;
            uint32_t rdataVa = 0; size_t rdataSize = 0;
            for (const Section& s : B.secs) {
                if (std::strncmp(s.name, ".rdata", 6) == 0) {
                    rdataVa = s.va;
                    rdataSize = s.vsize > s.rawsize ? s.vsize : s.rawsize;
                    break;
                }
            }
            size_t stNoSlot = 0, stNoHit0 = 0, stNoHitMulti = 0, stSmall = 0;
            if (rdataVa != 0 && rdataSize >= 8) {
                const uint8_t* rd = img.data() + rdataVa;
                size_t rdLen = rdataSize;
                if (rdataVa + rdLen > B.sizeOfImage) rdLen = B.sizeOfImage - rdataVa;
                auto searchPtrs = [&](const std::vector<uint64_t>& absList) -> int64_t {
                    if (absList.empty()) return -1;
                    std::vector<uint8_t> pat(absList.size() * 8);
                    for (size_t i = 0; i < absList.size(); ++i) {
                        std::memcpy(pat.data() + i * 8, &absList[i], 8);
                    }
                    int64_t hit = -1;
                    size_t cnt = 0;
                    for (size_t off = 0; off + pat.size() <= rdLen; off += 8) {
                        if (std::memcmp(rd + off, pat.data(), pat.size()) == 0) {
                            // 返回的是**映像内 RVA**（.rdata 段起点 + 段内偏移），
                            // 之前返回段内偏移，导致后面 vtNew 全错、回填恒为 0。
                            if (cnt == 0) hit = static_cast<int64_t>(rdataVa + off);
                            if (++cnt > 1) return -1;
                        }
                    }
                    return (cnt == 1) ? hit : -1;
                };
                // 与 loader 的 CorrectRvaInTables 同口径：
                //   1) 先在 oldT 上二分，找"包含该 RVA"的函数（.pdata 允许嵌套，向前回扫封顶 64）；
                //   2) 已映射才允许内部偏移，且只在 size 不变时保留偏移；
                //   3) 命中不到（gap 或回扫耗尽）-> 退回 leafMap。
                // 只允许"内容证据"(conf<=2)的槽参与 vtable 定位。
                // 段内配对填出来的 conf=3 是纯位置猜测：拿它当锚点去 .rdata 里搜，
                // 搜到的是那个"错函数"所在的 vtable，整表回填就会把别的类的方法写进来。
                auto confOf = [&](uint32_t oldRva) -> int {
                    const size_t nTot2 = oldT.size();
                    size_t lo3 = 0, hi3 = nTot2;
                    while (lo3 < hi3) {
                        const size_t mid = lo3 + (hi3 - lo3) / 2;
                        if (oldT[mid].begin <= oldRva) lo3 = mid + 1;
                        else hi3 = mid;
                    }
                    if (lo3 == 0) return -1;
                    const size_t idx = lo3 - 1;
                    if (oldT[idx].begin != oldRva) return -1;
                    return idx < conf.size() ? conf[idx] : -1;
                };
                auto mappedOf = [&](uint32_t oldRva) -> uint32_t {
                    const auto itLeaf = leafMap.find(oldRva);
                    const size_t nTot = oldT.size();
                    size_t lo2 = 0, hi2 = nTot;
                    while (lo2 < hi2) {
                        const size_t mid = lo2 + (hi2 - lo2) / 2;
                        if (oldT[mid].begin <= oldRva) lo2 = mid + 1;
                        else hi2 = mid;
                    }
                    if (lo2 > 0) {
                        size_t idx = lo2 - 1;
                        size_t scanned = 0;
                        for (;;) {
                            const Sig& oe = oldT[idx];
                            if (oldRva < static_cast<uint64_t>(oe.begin) + oe.size) {
                                if (mapping[idx] == UINT32_MAX) break;
                                const Sig& ne = newT[mapping[idx]];
                                uint32_t r = ne.begin;
                                if (oe.size == ne.size) r += static_cast<uint32_t>(oldRva - oe.begin);
                                return r;
                            }
                            if (idx == 0 || ++scanned >= 64) break;
                            --idx;
                        }
                    }
                    if (itLeaf != leafMap.end()) return itLeaf->second;
                    return UINT32_MAX;
                };
                struct SlotC { uint32_t offset; uint64_t abs; bool leaf; int cf; };
                std::unordered_set<uint32_t> claimedVt;
                for (const VtInfo& vt0 : vtables) {
                    const auto itc0 = leafMap.find(vt0.oldRva);
                    if (itc0 != leafMap.end()) claimedVt.insert(itc0->second);
                }
                auto backfillVtable = [&](const VtInfo& vt, uint32_t vtNew) {
                    leafMap.emplace(vt.oldRva, vtNew);
                    for (const VtSlot& s : vt.slots) {
                        if (leafMap.count(s.funcRva)) continue;
                        const uint64_t at = static_cast<uint64_t>(vtNew) + s.offset;
                        if (at + 8 > B.sizeOfImage) continue;
                        uint64_t v = 0;
                        std::memcpy(&v, img.data() + at, 8);
                        if (v < base) continue;
                        const uint64_t nrva = v - base;
                        if (nrva >= B.sizeOfImage) continue;
                        const auto itIdx = std::lower_bound(oldT.begin(), oldT.end(), s.funcRva,
                            [](const Sig& x, uint32_t y) { return x.begin < y; });
                        const bool isLeaf = (itIdx == oldT.end() || itIdx->begin != s.funcRva);
                        bool slotOk = true;
                        {
                            const auto ita = aobByRva.find(s.funcRva);
                            if (ita != aobByRva.end()) {
                                const AobInfo& inf = ita->second;
                                if (inf.bodySize >= 8 &&
                                    inf.dataOffset + static_cast<size_t>(inf.bodySize) * 2 <= aobData.size() &&
                                    static_cast<uint64_t>(nrva) + inf.bodySize <= B.sizeOfImage) {
                                    const uint8_t* bd = aobData.data() + inf.dataOffset;
                                    const uint8_t* mk = bd + inf.bodySize;
                                    for (size_t k2 = 0; k2 < inf.bodySize; ++k2) {
                                        if (mk[k2] && img[nrva + k2] != bd[k2]) { slotOk = false; break; }
                                    }
                                }
                            }
                        }
                        if (slotOk && leafMap.emplace(s.funcRva, static_cast<uint32_t>(nrva)).second) {
                            if (isLeaf) ++vtBfLeaf; else ++vtBfPdata;
                        }
                    }
                };
                for (const VtInfo& vt : vtables) {
                    std::vector<SlotC> all;
                    all.reserve(vt.slots.size());
                    for (const VtSlot& s : vt.slots) {
                        const uint32_t nf = mappedOf(s.funcRva);
                        if (nf == UINT32_MAX) continue;
                        const bool isLeaf = leafMap.find(s.funcRva) != leafMap.end();
                        all.push_back(SlotC{ s.offset, base + nf, isLeaf, confOf(s.funcRva) });
                    }
                    if (all.empty()) continue;
                    std::vector<SlotC> pdataCs, leafCs;
                    for (const SlotC& c : all) (c.leaf ? leafCs : pdataCs).push_back(c);
                    int64_t hit = -1; uint32_t hitOffset = 0;
                    for (const SlotC& c : pdataCs) {
                        if (c.cf == 3) continue;   // 纯位置猜测不能单独定位 vtable
                        const int64_t h = searchPtrs({ c.abs });
                        if (h >= 0) { hit = h; hitOffset = c.offset; break; }
                    }
                    if (hit < 0 && pdataCs.size() >= 2) {
                        for (size_t i = 0; i < pdataCs.size() && hit < 0; ++i) {
                            std::vector<uint64_t> seq;
                            seq.push_back(pdataCs[i].abs);
                            for (size_t j = i + 1; j < pdataCs.size(); ++j) {
                                if (pdataCs[j].offset != pdataCs[j - 1].offset + 8) break;
                                seq.push_back(pdataCs[j].abs);
                                const int64_t h = searchPtrs(seq);
                                if (h >= 0) { hit = h; hitOffset = pdataCs[i].offset; break; }
                            }
                        }
                    }
                    if (hit < 0) {
                        for (const SlotC& c : leafCs) {
                            if (c.cf == 3) continue;
                            const int64_t h = searchPtrs({ c.abs });
                            if (h >= 0) { hit = h; hitOffset = c.offset; break; }
                        }
                    }
                    if (hit < 0 && leafCs.size() >= 2) {
                        for (size_t i = 0; i < leafCs.size() && hit < 0; ++i) {
                            std::vector<uint64_t> seq;
                            seq.push_back(leafCs[i].abs);
                            for (size_t j = i + 1; j < leafCs.size(); ++j) {
                                if (leafCs[j].offset != leafCs[j - 1].offset + 8) break;
                                seq.push_back(leafCs[j].abs);
                                const int64_t h = searchPtrs(seq);
                                if (h >= 0) { hit = h; hitOffset = leafCs[i].offset; break; }
                            }
                        }
                    }
                    // loader 的四级判据都失败后，再试"任意两个已映射槽"（不要求相邻）。
                    // 相邻只是特例：槽顺序在跨版本时会变，非相邻的两点在 .rdata 里
                    // 同时按原偏移出现，同样是强证据。仍要求恰好 1 处命中。
                    if (hit < 0 && all.size() >= 2) {
                        for (size_t a2 = 0; a2 < all.size() && hit < 0; ++a2) {
                            for (size_t b2 = a2 + 1; b2 < all.size() && hit < 0; ++b2) {
                                const uint64_t pa = all[a2].abs, pb = all[b2].abs;
                                if (all[b2].offset == all[a2].offset) continue;
                                size_t cnt2 = 0; int64_t cand2 = -1;
                                for (size_t off2 = 0; off2 + 8 <= rdLen; off2 += 8) {
                                    uint64_t v2 = 0;
                                    std::memcpy(&v2, rd + off2, 8);
                                    if (v2 != pa) continue;
                                    const int64_t base2 = static_cast<int64_t>(off2) -
                                        static_cast<int64_t>(all[a2].offset);
                                    const int64_t at2 = base2 + static_cast<int64_t>(all[b2].offset);
                                    if (at2 < 0 || static_cast<size_t>(at2) + 8 > rdLen) continue;
                                    uint64_t v3 = 0;
                                    std::memcpy(&v3, rd + at2, 8);
                                    if (v3 != pb) continue;
                                    cand2 = base2;
                                    if (++cnt2 > 1) break;
                                }
                                if (cnt2 == 1 && cand2 >= 0) {
                                    hit = rdataVa + cand2;
                                    hitOffset = all[a2].offset;
                                }
                            }
                        }
                    }
                    if (hit < 0) {
                        if (all.empty()) ++stNoSlot;
                        else if (all.size() < 2) ++stSmall;
                        else ++stNoHitMulti;
                        continue;
                    }
                    if (static_cast<uint32_t>(hit) < hitOffset) { ++stNoHit0; continue; }
                    const uint32_t vtNew = static_cast<uint32_t>(hit) - hitOffset;
                    ++vtLocated;
                    claimedVt.insert(vtNew);
                    backfillVtable(vt, vtNew);
                }

                // 第二轮：第一轮已经占住无歧义的 vtable；对单槽/多槽但第一轮
                // 因候选不唯一而放弃的旧 vtable，用"候选 - 已占用"消歧。
                // GetUnit 的旧 Unit vtable 只靠 950B60 一个槽定位；950B90 同时
                // 出现在 City/Unit 两个 vtable，第一轮会放弃，第二轮排除 City 后
                // 只剩 Unit，再回填 slot 0 的 GetUnit。
                size_t vt2Located = 0, vt2Ambiguous = 0, vt2Empty = 0;
                for (const VtInfo& vt : vtables) {
                    if (leafMap.count(vt.oldRva)) continue;
                    std::vector<SlotC> all;
                    all.reserve(vt.slots.size());
                    for (const VtSlot& s : vt.slots) {
                        const uint32_t nf = mappedOf(s.funcRva);
                        if (nf == UINT32_MAX) continue;
                        const bool isLeaf = leafMap.find(s.funcRva) != leafMap.end();
                        all.push_back(SlotC{ s.offset, base + nf, isLeaf, confOf(s.funcRva) });
                    }
                    if (all.empty()) continue;
                    std::vector<uint32_t> cand;
                    bool firstSlot = true;
                    for (const SlotC& c : all) {
                        if (c.cf == 3) continue;
                        std::vector<uint32_t> cur;
                        for (size_t off = 0; off + 8 <= rdLen; off += 8) {
                            uint64_t v = 0;
                            std::memcpy(&v, rd + off, 8);
                            if (v != c.abs) continue;
                            const int64_t b2 = static_cast<int64_t>(rdataVa) +
                                static_cast<int64_t>(off) - static_cast<int64_t>(c.offset);
                            if (b2 < 0 || static_cast<uint64_t>(b2) + 8 > B.sizeOfImage) continue;
                            cur.push_back(static_cast<uint32_t>(b2));
                        }
                        std::sort(cur.begin(), cur.end());
                        cur.erase(std::unique(cur.begin(), cur.end()), cur.end());
                        if (firstSlot) {
                            cand = std::move(cur);
                            firstSlot = false;
                        } else {
                            std::vector<uint32_t> inter;
                            std::set_intersection(cand.begin(), cand.end(), cur.begin(), cur.end(),
                                std::back_inserter(inter));
                            cand.swap(inter);
                        }
                        if (cand.empty()) break;
                    }
                    if (firstSlot || cand.empty()) { ++vt2Empty; continue; }
                    cand.erase(std::remove_if(cand.begin(), cand.end(),
                        [&](uint32_t v) { return claimedVt.count(v) != 0; }), cand.end());
                    if (cand.size() != 1) { ++vt2Ambiguous; continue; }
                    const uint32_t vtNew = cand[0];
                    claimedVt.insert(vtNew);
                    backfillVtable(vt, vtNew);
                    ++vt2Located;
                    ++vtLocated;
                }
                std::printf("[v5] round2 vtables: located %zu, ambiguous %zu, no-candidate %zu\n",
                    vt2Located, vt2Ambiguous, vt2Empty);
            }
            std::printf("[v5] vtable located %zu / %zu, backfill pdata %zu + leaf %zu\n",
                vtLocated, vtTotal, vtBfPdata, vtBfLeaf);
            std::printf("[v5] 未定位原因: 无已映射槽 %zu, 只有1个槽 %zu, 多槽但搜不到 %zu, 命中越界 %zu\n",
                stNoSlot, stSmall, stNoHitMulti, stNoHit0);
        } else {
            std::printf("[v5] vtable 段读取失败\n");
        }
    }



    // ---- 内容证据优先于位置插值 ----
    // 段内配对只填"没人占"的槽，但它看不见 leafMap（传播/字符串写的是 leafMap）。
    // 于是同一条旧函数可能既是 conf=3 的插值、又在 leafMap 里有内容证据给出的地址。
    // 这里把这类条目改成内容证据的答案：插值只是按位次猜，不能压过验证过的结果。
    {
        std::unordered_map<uint32_t, size_t> newIdxOfBegin;
        newIdxOfBegin.reserve(m * 2);
        for (size_t j = 0; j < m; ++j) newIdxOfBegin.emplace(newT[j].begin, j);
        size_t overridden = 0, lostSlot = 0;
        for (size_t i = 0; i < n; ++i) {
            if (mapping[i] == UINT32_MAX || conf[i] != 3) continue;
            const auto lk = leafMap.find(oldT[i].begin);
            if (lk == leafMap.end()) continue;
            const auto nj = newIdxOfBegin.find(lk->second);
            if (nj == newIdxOfBegin.end()) continue;
            if (nj->second == mapping[i]) continue;
            ++overridden;
            if (oldT[i].begin == 0x6C8EE0u || oldT[i].begin == 0x5B8150u) ++lostSlot;
            mapping[i] = static_cast<uint32_t>(nj->second);
            conf[i] = 1;   // 内容证据（调用关系/字符串）视为强
        }
        if (overridden) {
            std::printf("[order] 插值被内容证据覆盖 %zu 条\n", overridden);
        }
        (void)lostSlot;
    }

    // 最终统计：pdata 映射 + 叶子映射（leafMap）合并后的覆盖面。
    // 运行时日志里 flat map ready entries 就是这两个的并集大小。
    // ---- v10：多候选消歧（头哈希/AOB 给出多个候选时，用 vices 位置指纹收敛到 1）----
    // 现状是二值判断：唯一命中就采用、多命中就放弃，570 条 pdata 卡在多命中。
    // 这里在'多候选'场景下再用 vices 做一次筛选，仍要求**收敛到唯一**才采纳，维持 fail-closed。
    size_t v10 = 0, v10cand = 0, v10multi = 0;
    if (!cont.empty()) {
        std::unordered_map<uint32_t, AobInfo> aob10;
        std::vector<uint8_t> aob10Data;
        std::vector<uint32_t> order10;
        std::vector<std::vector<VicePair>> vices10;
        if (LoadAob(cont, kImageId, aob10, aob10Data, &order10, &vices10)) {
            const size_t A10 = order10.size();
            std::unordered_map<uint32_t, uint32_t> aobIdx10;
            for (uint32_t i = 0; i < A10; ++i) aobIdx10.emplace(order10[i], i);
            std::unordered_set<uint32_t> used10;
            for (size_t i = 0; i < n; ++i) {
                if (mapping[i] != UINT32_MAX && mapping[i] < m) used10.insert(newT[mapping[i]].begin);
            }
            auto mappedRva10 = [&](uint32_t oldRva) -> uint32_t {
                const auto lp = leafMap.find(oldRva);
                if (lp != leafMap.end()) return lp->second;
                const auto lb = std::lower_bound(oldT.begin(), oldT.end(), oldRva,
                    [](const Sig& s, uint32_t v) { return s.begin < v; });
                if (lb == oldT.end() || lb->begin != oldRva) return UINT32_MAX;
                const size_t oi = static_cast<size_t>(lb - oldT.begin());
                if (mapping[oi] == UINT32_MAX) return UINT32_MAX;
                return newT[mapping[oi]].begin;
            };
            std::unordered_map<uint32_t, std::vector<uint32_t>> tg10;
            auto targets10 = [&](uint32_t ni) -> const std::vector<uint32_t>& {
                auto itc = tg10.find(ni);
                if (itc != tg10.end()) return itc->second;
                std::vector<uint32_t> tg;
                const Sig& ne = newT[ni];
                uint64_t endRva = static_cast<uint64_t>(ne.begin) + ne.size;
                if (endRva > B.sizeOfImage) endRva = B.sizeOfImage;
                for (uint64_t va = ne.begin; va + 5 <= endRva; ++va) {
                    const uint8_t* p = RvaToPtr(B, static_cast<uint32_t>(va), 5);
                    if (p == nullptr || p[0] != 0xE8) continue;
                    int32_t rel = 0;
                    std::memcpy(&rel, p + 1, 4);
                    const int64_t t = static_cast<int64_t>(va) + 5 + rel;
                    if (t <= 0 || t >= static_cast<int64_t>(B.sizeOfImage)) continue;
                    tg.push_back(static_cast<uint32_t>(t));
                }
                return tg10.emplace(ni, std::move(tg)).first->second;
            };
            std::unordered_map<uint64_t, std::vector<uint32_t>> newHead10;
            for (size_t j = 0; j < m; ++j) {
                const uint64_t h = HeadHash(B, newT[j]);
                if (h != 0) newHead10[h].push_back(static_cast<uint32_t>(j));
            }
            const std::vector<uint8_t> img10 = ImageOf(B);
            const auto aobOk10 = [&](uint32_t oldRva, uint32_t newRva) -> bool {
                const auto ita = aob10.find(oldRva);
                if (ita == aob10.end()) return true;      // 无指纹，保留 vices 判据
                const AobInfo& inf = ita->second;
                if (inf.bodySize < 4) return true;
                if (inf.dataOffset + static_cast<size_t>(inf.bodySize) * 2 > aob10Data.size()) return false;
                const uint64_t at = static_cast<uint64_t>(newRva) + inf.windowOffset;
                if (at + inf.bodySize > B.sizeOfImage) return false;
                const uint8_t* body = aob10Data.data() + inf.dataOffset;
                const uint8_t* mask = body + inf.bodySize;
                for (size_t k = 0; k < inf.bodySize; ++k) {
                    if (mask[k] && img10[static_cast<size_t>(at) + k] != body[k]) return false;
                }
                return true;
            };
            size_t v10aobRejected = 0;
            for (size_t i = 0; i < n; ++i) {
                if (mapping[i] != UINT32_MAX) continue;
                const auto itH = newHead10.find(HeadHash(A, oldT[i]));
                if (itH == newHead10.end()) continue;
                std::vector<uint32_t> cands;
                for (uint32_t j : itH->second) {
                    if (used10.count(newT[j].begin)) continue;
                    cands.push_back(j);
                }
                if (cands.size() < 2) continue;
                ++v10cand;
                // 用 vices：候选的第 callIndex 条 call 必须指向已映射的 callee 新地址
                const auto ai = aobIdx10.find(oldT[i].begin);
                if (ai == aobIdx10.end() || ai->second >= vices10.size()) { ++v10multi; continue; }
                struct W { uint32_t k; uint32_t t; };
                std::vector<W> want;
                for (const VicePair& vp : vices10[ai->second]) {
                    if (vp.callIndex == 0 || vp.calleeIdx >= A10) continue;
                    const uint32_t nr = mappedRva10(order10[vp.calleeIdx]);
                    if (nr == UINT32_MAX) continue;
                    want.push_back(W{ vp.callIndex, nr });
                    if (want.size() >= 64) break;
                }
                if (want.empty()) { ++v10multi; continue; }
                uint32_t pick = UINT32_MAX; size_t cnt = 0;
                for (uint32_t j : cands) {
                    const std::vector<uint32_t>& tg = targets10(j);
                    bool ok = true;
                    for (const W& w : want) {
                        if (w.k > tg.size() || tg[w.k - 1] != w.t) { ok = false; break; }
                    }
                    if (!ok) continue;
                    pick = j;
                    if (++cnt > 1) break;
                }
                if (cnt != 1) {
                    if (!want.empty() && v10multi < 3) {
                        std::printf("[dbg] 歧义例 oldRva=0x%X，callee 约束 %zu 条；候选 %zu 个\n",
                            oldT[i].begin, want.size(), cands.size());
                    }
                    ++v10multi; continue;
                }
                // AOB 全文不符不能直接判错：跨版本函数内部 call/data 地址变了，
                // 但函数身份仍可能正确（IDA 抽查已证实）。这里只告警，不否决。
                if (!aobOk10(oldT[i].begin, newT[pick].begin)) ++v10aobRejected;
                mapping[i] = pick;
                conf[i] = 2;                 // v10 也是中等证据，不能留 0
                used10.insert(newT[pick].begin);
                ++v10;
            }
            std::printf("[v10] 多候选 %zu 条，vices 消歧后采纳 %zu，AOB 警示 %zu，仍有歧义 %zu\n",
                v10cand, v10, v10aobRejected, v10multi);
        }
    }
    // ---- 唯一性收口：一个新函数只能被一个旧函数占用 ----
    // 各阶段的赋值点都是"我能定位就写"，没有统一的 1:1 检查，于是会出现两个旧函数
    // 写进同一个新函数（实测 42 个槽）。后写的那个往往没有先写的可信：
    // 这里统一裁决——先比证据强度(conf)，同强度再用"被调集合"判，
    // 仍然判不出来就全部撤销（fail-closed），宁可少配不可错配。
    {
        std::unordered_map<uint32_t, AobInfo> aobU;
        std::vector<uint8_t> aobUData;
        std::vector<uint32_t> orderU;
        std::vector<std::vector<VicePair>> vicesU;
        const bool haveVice = LoadAob(cont, kImageId, aobU, aobUData, &orderU, &vicesU);
        std::unordered_map<uint32_t, uint32_t> aobIdxU;
        if (haveVice) {
            aobIdxU.reserve(orderU.size() * 2);
            for (uint32_t i2 = 0; i2 < orderU.size(); ++i2) aobIdxU.emplace(orderU[i2], i2);
        }
        std::unordered_map<uint32_t, std::vector<size_t>> owners;
        owners.reserve(m);
        for (size_t i = 0; i < n; ++i) {
            if (mapping[i] != UINT32_MAX) owners[mapping[i]].push_back(i);
        }
        size_t dupSlots = 0, released = 0;
        // 复用一个"反查 + 调用扫描"小工具
        std::unordered_map<uint32_t, uint32_t> inv2;
        bool invReady = false;
        const auto callTargets = [&](uint32_t rva, uint32_t size, std::vector<uint32_t>& out) {
            out.clear();
            const uint64_t lim = static_cast<uint64_t>(rva) + size;
            for (uint64_t va = rva; va + 5 <= lim && va + 5 <= B.sizeOfImage; ++va) {
                const uint8_t* pp = RvaToPtr(B, static_cast<uint32_t>(va), 5);
                if (pp == nullptr || pp[0] != 0xE8) continue;
                int32_t rel = 0;
                std::memcpy(&rel, pp + 1, 4);
                const int64_t t2 = static_cast<int64_t>(va) + 5 + rel;
                if (t2 <= 0 || t2 >= static_cast<int64_t>(B.sizeOfImage)) continue;
                out.push_back(static_cast<uint32_t>(t2));
            }
        };
        std::vector<uint32_t> buf2;
        for (auto& kv : owners) {
            if (kv.second.size() < 2) continue;
            ++dupSlots;
            const size_t newIdx = kv.first;
            int bestConf = 99; size_t bestScore = 0; int bestCount = 0; long bestOld = -1;
            for (size_t oi : kv.second) {
                const int c2 = conf[oi];
                size_t score = 0;
                if (!invReady) {
                    invReady = true;
                    inv2.reserve(m * 2);
                    for (size_t i2 = 0; i2 < n; ++i2) {
                        if (mapping[i2] == UINT32_MAX || conf[i2] == 3) continue;
                        inv2.emplace(newT[mapping[i2]].begin, oldT[i2].begin);
                    }
                }
                const auto ita = aobIdxU.find(oldT[oi].begin);
                if (haveVice && ita != aobIdxU.end() && ita->second < vicesU.size() &&
                    !vicesU[ita->second].empty()) {
                    std::unordered_set<uint32_t> oc2;
                    for (const VicePair& vp2 : vicesU[ita->second]) {
                        if (vp2.callIndex & 0x80000000u) continue;
                        if (vp2.calleeIdx < orderU.size()) oc2.insert(orderU[vp2.calleeIdx]);
                    }
                    if (!oc2.empty()) {
                        callTargets(newT[newIdx].begin, newT[newIdx].size, buf2);
                        for (uint32_t t2 : buf2) {
                            const auto itx = inv2.find(t2);
                            if (itx != inv2.end() && oc2.count(itx->second)) ++score;
                        }
                    }
                }
                const bool better = (c2 < bestConf) || (c2 == bestConf && score > bestScore);
                if (better) { bestConf = c2; bestScore = score; bestOld = static_cast<long>(oi); bestCount = 1; }
                else if (c2 == bestConf && score == bestScore) { ++bestCount; }
            }
            // 同强度同证据无法区分 -> 全部撤销
            if (bestCount > 1 && bestScore == 0) {
                for (size_t oi : kv.second) {
                    mapping[oi] = UINT32_MAX;
                    conf[oi] = 0;
                    ++released;
                }
                continue;
            }
            for (size_t oi : kv.second) {
                if (static_cast<long>(oi) == bestOld) continue;
                mapping[oi] = UINT32_MAX;
                conf[oi] = 0;
                ++released;
            }
        }
        if (dupSlots != 0) {
            std::printf("[uniq] 重复目标槽 %zu 个，撤销 %zu 条\n", dupSlots, released);
        }
        // leafMap 同样要收口：它和 mapping 可能指向同一个新函数，
        // 也可能自己内部重复（传播/字符串写的是 leafMap，不受上面那段管）。
        {
            std::unordered_set<uint32_t> usedT;
            usedT.reserve(m);
            for (size_t i = 0; i < n; ++i) {
                if (mapping[i] != UINT32_MAX) usedT.insert(newT[mapping[i]].begin);
            }
            std::unordered_set<uint32_t> seenT;
            seenT.reserve(leafMap.size());
            size_t dropL = 0;
            for (auto it = leafMap.begin(); it != leafMap.end();) {
                if (usedT.count(it->second) || !seenT.insert(it->second).second) {
                    it = leafMap.erase(it);
                    ++dropL;
                } else {
                    ++it;
                }
            }
            if (dropL != 0) std::printf("[uniq] leafMap 撤销 %zu 条与 mapping 冲突/自重复\n", dropL);
        }
    }

    // --dump <path>：把最终映射（旧 RVA -> 新 RVA）写成 TSV，供 rva_to_symbol 内嵌"已匹配集合"。
    {
        const char* dumpPath = nullptr;
        for (int a = 2; a + 1 < argc; ++a) {
            if (std::strcmp(argv[a], "--dump") == 0) dumpPath = argv[a + 1];
        }
        if (dumpPath != nullptr) {
            std::FILE* fp = std::fopen(dumpPath, "w");
            if (fp != nullptr) {
                std::fprintf(fp, "# image=%u old_rva\tnew_rva\tconf(1=strong 2=mid 3=low)\n", kImageId);
                for (size_t i = 0; i < n; ++i) {
                    if (mapping[i] == UINT32_MAX) continue;
                    std::fprintf(fp, "%u\t0x%X\t0x%X\t%u\n", kImageId, oldT[i].begin,
                        newT[mapping[i]].begin, static_cast<unsigned>(conf[i]));
                }
                for (const auto& kv : leafMap) {
                    std::fprintf(fp, "%u\t0x%X\t0x%X\n", kImageId, kv.first, kv.second);
                }
                std::fclose(fp);
                std::printf("[dump] 已写出 %s\n", dumpPath);
            }
        }
    }

    // 注意：matched 变量是前面各阶段算的，v6 会改 mapping，必须在末尾重算。
    size_t matchedFinal = 0;
    for (size_t i = 0; i < n; ++i) if (mapping[i] != UINT32_MAX) ++matchedFinal;
    {
        size_t overlap = 0, diff = 0, diffConf3 = 0, leafVerified = 0;
        for (size_t i = 0; i < n; ++i) {
            if (mapping[i] == UINT32_MAX) continue;
            const auto lk = leafMap.find(oldT[i].begin);
            if (lk == leafMap.end()) continue;
            ++overlap;
            if (newT[mapping[i]].begin == lk->second) continue;
            ++diff;
            if (conf[i] == 3) ++diffConf3;
        }
        std::printf("[overlap] mapping 与 leafMap 同址 %zu 条，其中目标不同 %zu 条（conf=3 占 %zu）\n",
            overlap, diff, diffConf3);
    }


    std::unordered_set<uint32_t> flatOld;   // 旧 RVA 已覆盖的集合
    for (size_t i = 0; i < n; ++i) if (mapping[i] != UINT32_MAX) flatOld.insert(oldT[i].begin);
    for (const auto& kv : leafMap) flatOld.insert(kv.first);
    std::printf("[total] pdata matched : %zu / %zu (%.2f%%)  [v1 %+ld]\n",
        matchedFinal, n, n ? 100.0 * matchedFinal / n : 0.0,
        static_cast<long>(matchedFinal) - static_cast<long>(v1matched));
    // 探针：未匹配 pdata 里"有 strRefs"的条目，字符串在新映像里到底什么情况
    {
        ContainerHeader chp{};
        std::memcpy(&chp, cont.data(), sizeof(chp));
        std::vector<std::string> sp3;
        std::vector<uint32_t> sRva; std::vector<uint8_t> sKind;
        std::vector<std::vector<uint32_t>> sRefs;
        bool okp = false;
        for (uint32_t mi = 0; mi < chp.moduleCount; ++mi) {
            const uint64_t mo = static_cast<uint64_t>(chp.moduleTableOffset) +
                static_cast<uint64_t>(mi) * sizeof(ModuleDesc);
            if (mo + sizeof(ModuleDesc) > cont.size()) break;
            ModuleDesc md{};
            std::memcpy(&md, cont.data() + mo, sizeof(md));
            if (md.imageId != kImageId) continue;
            if (!md.stringTableOffset || !md.stringCount || md.strRefOffset <= md.stringTableOffset) break;
            const uint8_t* q = cont.data() + md.stringTableOffset + 4;
            const uint8_t* lim = cont.data() + md.strRefOffset;
            for (uint32_t k = 0; k < md.stringCount; ++k) {
                const size_t mx = static_cast<size_t>(lim - q);
                const size_t ln = strnlen(reinterpret_cast<const char*>(q), mx);
                if (ln >= mx) { okp = false; break; }
                sp3.emplace_back(reinterpret_cast<const char*>(q), ln);
                q += ln + 1;
                okp = true;
            }
            if (!okp) break;
            size_t cur3 = md.strRefOffset;
            for (uint32_t k = 0; k < md.symbolCount; ++k) {
                const uint64_t so3 = static_cast<uint64_t>(md.symbolOffset) +
                    static_cast<uint64_t>(k) * sizeof(SymbolEntry);
                if (so3 + sizeof(SymbolEntry) > cont.size()) break;
                SymbolEntry se3{};
                std::memcpy(&se3, cont.data() + so3, sizeof(se3));
                std::vector<uint32_t> rf;
                if (cur3 + 4 <= cont.size()) {
                    uint32_t nr = 0;
                    std::memcpy(&nr, cont.data() + cur3, 4);
                    cur3 += 4;
                    if (nr <= 8192 && cur3 + static_cast<uint64_t>(nr) * 4 <= cont.size()) {
                        for (uint32_t z = 0; z < nr; ++z) {
                            uint32_t id = 0;
                            std::memcpy(&id, cont.data() + cur3 + z * 4, 4);
                            rf.push_back(id);
                        }
                        cur3 += static_cast<uint64_t>(nr) * 4;
                    }
                }
                sRva.push_back(se3.old_rva);
                sKind.push_back(se3.kind);
                sRefs.push_back(std::move(rf));
            }
            break;
        }
        if (okp) {
            const std::vector<uint8_t> imP = ImageOf(B);
            int printed = 0;
            for (size_t q2 = 0; q2 < sRva.size() && printed < 3; ++q2) {
                if (sKind[q2] != 0 || sRefs[q2].empty()) continue;
                const auto lb = std::lower_bound(oldT.begin(), oldT.end(), sRva[q2],
                    [](const Sig& s2, uint32_t v) { return s2.begin < v; });
                if (lb == oldT.end() || lb->begin != sRva[q2]) continue;
                const size_t oi3 = static_cast<size_t>(lb - oldT.begin());
                if (mapping[oi3] != UINT32_MAX) continue;
                ++printed;
                std::printf("[probe] oldRva=0x%X strRefs=%zu\n", sRva[q2], sRefs[q2].size());
                for (size_t z = 0; z < sRefs[q2].size() && z < 3; ++z) {
                    const uint32_t id = sRefs[q2][z];
                    if (id >= sp3.size()) continue;
                    const std::string& str = sp3[id];
                    size_t hits = 0; uint32_t firstAt = 0;
                    for (size_t pp = 0; pp + str.size() < imP.size(); ++pp) {
                        if (imP[pp] != static_cast<uint8_t>(str[0])) continue;
                        if (std::memcmp(imP.data() + pp, str.data(), str.size()) != 0) continue;
                        if (hits == 0) firstAt = static_cast<uint32_t>(pp);
                        if (++hits >= 8) break;
                        pp += str.size() - 1;
                    }
                    std::printf("   串[%zu] len=%zu 命中=%zu 首址=0x%X 内容=%.60s\n",
                        z, str.size(), hits, firstAt, str.c_str());
                }
            }
        }
    }
    // 未匹配 pdata 条目的画像：看它们到底缺什么证据
    {
        size_t um = 0, hasAob = 0, hasHead = 0, hasStr = 0;
        size_t small16 = 0, small32 = 0, small64 = 0, small128 = 0, big = 0;
        std::unordered_map<uint32_t, AobInfo> aobD;
        std::vector<uint8_t> aobDData;
        std::vector<uint32_t> orderD;
        std::vector<std::vector<VicePair>> vicesD;
        LoadAob(cont, kImageId, aobD, aobDData, &orderD, &vicesD);
        for (size_t i = 0; i < n; ++i) {
            if (mapping[i] != UINT32_MAX) continue;
            ++um;
            const Sig& s = oldT[i];
            if (aobD.count(s.begin)) ++hasAob;
            if (stored.count(s.begin)) ++hasHead;
            if (s.size < 16) ++small16;
            else if (s.size < 32) ++small32;
            else if (s.size < 64) ++small64;
            else if (s.size < 128) ++small128;
            else ++big;
        }
        (void)hasStr;
        // 进一步分类：这些函数为什么没匹配上
        std::unordered_map<uint64_t, std::vector<uint32_t>> newHead;
        std::vector<uint64_t> hNew(m, 0);
        for (size_t j = 0; j < m; ++j) {
            hNew[j] = HeadHash(B, newT[j]);
            if (hNew[j] != 0) newHead[hNew[j]].push_back(static_cast<uint32_t>(j));
        }
        std::unordered_set<uint32_t> usedNew;
        for (size_t i = 0; i < n; ++i) {
            if (mapping[i] != UINT32_MAX && mapping[i] < m) usedNew.insert(newT[mapping[i]].begin);
        }
        size_t cGone = 0, cAmb = 0, cClaimed = 0, cShould = 0;
        for (size_t i = 0; i < n; ++i) {
            if (mapping[i] != UINT32_MAX) continue;
            const auto itH = newHead.find(HeadHash(A, oldT[i]));
            if (itH == newHead.end()) { ++cGone; continue; }
            if (itH->second.size() > 1) { ++cAmb; continue; }
            const Sig& cand = newT[itH->second[0]];
            if (usedNew.count(cand.begin)) ++cClaimed;
            else ++cShould;
        }
        size_t cViaLeaf = 0;
        for (size_t i = 0; i < n; ++i) {
            if (mapping[i] != UINT32_MAX) continue;
            if (leafMap.count(oldT[i].begin)) ++cViaLeaf;
        }
        std::printf("[unmatched] 分类: 新侧无同头哈希 %zu（改过/已删）, 多头哈希 %zu, "
                    "候选已被占 %zu, 本该命中 %zu\n", cGone, cAmb, cClaimed, cShould);
        std::printf("[unmatched] 其中已由叶子/传播/vtable 路径覆盖 %zu，真正空缺 %zu\n",
            cViaLeaf, um - cViaLeaf);
        std::printf("[unmatched] pdata 未匹配 %zu 条：有 AOB 指纹 %zu、有头哈希 %zu\n",
            um, hasAob, hasHead);
        std::printf("[unmatched] 尺寸分布: <16:%zu  16-32:%zu  32-64:%zu  64-128:%zu  >=128:%zu\n",
            small16, small32, small64, small128, big);
    }

    std::printf("[total] flat map      : %zu 条（pdata %zu + leaf %zu）\n",
        flatOld.size(), matchedFinal, leafMap.size());
    return 0;
}

}  // namespace matchmode
