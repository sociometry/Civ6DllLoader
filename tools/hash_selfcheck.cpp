// hash_selfcheck：对拍「构建期」与「运行期」两份归一化哈希实现是否逐位等价。
//
// 为什么要它：全函数体归一化哈希有两份独立手写的实现——
//   · 构建期：tools/build_helper.exe fullhash（sidecar 用它写进容器 fullHash 字段）
//   · 运行期：DllLoaderRuntime/NormHash.cpp 的 MaskedBodyHash
// 两者不是同一份源码编译出来的。一旦规则漂移，运行时算出的值与容器里存的永不相等，
// 候选并列裁决会静默失效（不错配，但功能等于没装），而且没有任何日志。
//
// 用法：
//   hash_selfcheck <pe> <pairs.bin> <build_helper.exe> <fullhash_out.bin>
//   其中 pairs.bin = <I count> + count × { <I rva><I size> }，
//   fullhash_out.bin 是 build_helper fullhash 对同一份 pairs.bin 的输出。
// 输出：不一致条数与首个不符的 RVA / 两个哈希；退出码 0 = 全部一致。
//
// 构建（见 tools/README.md）：
//   cl /O2 /EHsc /std:c++17 /utf-8 /I DllLoaderRuntime hash_selfcheck.cpp ^
//      ../DllLoaderRuntime/NormHash.cpp ../third_party/hde/hde64.c

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "../DllLoaderRuntime/NormHash.h"

namespace {

struct Layout { uint32_t textRva = 0, textSize = 0, textRawPtr = 0, imageSize = 0, dataFloor = 0; bool ok = false; };

Layout ReadLayout(const std::vector<uint8_t>& pe) {
    Layout t;
    if (pe.size() < 0x200) return t;
    uint32_t e = 0;
    std::memcpy(&e, pe.data() + 0x3C, 4);
    if (static_cast<size_t>(e) + 0x18 > pe.size()) return t;
    const size_t fh = static_cast<size_t>(e) + 4;
    uint16_t nsec = 0, optSize = 0;
    std::memcpy(&nsec, pe.data() + fh + 2, 2);
    std::memcpy(&optSize, pe.data() + fh + 16, 2);
    const size_t opt = fh + 20;
    std::memcpy(&t.imageSize, pe.data() + opt + 56, 4);
    const size_t secOff = opt + optSize;
    uint32_t floor = 0;
    for (uint16_t i = 0; i < nsec; ++i) {
        const size_t b = secOff + static_cast<size_t>(i) * 40;
        if (b + 40 > pe.size()) break;
        uint32_t vsize = 0, va = 0, rawptr = 0, chars = 0;
        std::memcpy(&vsize, pe.data() + b + 8, 4);
        std::memcpy(&va, pe.data() + b + 12, 4);
        std::memcpy(&rawptr, pe.data() + b + 20, 4);
        std::memcpy(&chars, pe.data() + b + 36, 4);
        if (std::memcmp(pe.data() + b, ".text\0\0\0", 8) == 0) {
            t.textRva = va; t.textSize = vsize; t.textRawPtr = rawptr;
        }
        if ((chars & 0x20000000u) == 0 && vsize != 0) {
            if (floor == 0 || va < floor) floor = va;
        }
    }
    t.dataFloor = floor;
    t.ok = (t.textRva != 0 && t.textSize != 0);
    return t;
}

bool ReadAll(const char* path, std::vector<uint8_t>* out) {
    FILE* f = std::fopen(path, "rb");
    if (f == nullptr) return false;
    std::fseek(f, 0, SEEK_END);
    const long n = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (n < 0) { std::fclose(f); return false; }
    out->resize(static_cast<size_t>(n));
    const size_t got = (n == 0) ? 0 : std::fread(out->data(), 1, static_cast<size_t>(n), f);
    std::fclose(f);
    return got == static_cast<size_t>(n);
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 5) {
        std::fprintf(stderr,
            "usage: hash_selfcheck <pe> <pairs.bin> <build_helper.exe> <fullhash_out.bin>\n");
        return 2;
    }
    std::vector<uint8_t> pe;
    if (!ReadAll(argv[1], &pe)) { std::fprintf(stderr, "cannot read pe\n"); return 2; }
    const Layout lay = ReadLayout(pe);
    if (!lay.ok) { std::fprintf(stderr, "bad pe\n"); return 2; }

    std::vector<uint8_t> pairs;
    if (!ReadAll(argv[2], &pairs)) { std::fprintf(stderr, "cannot read pairs\n"); return 2; }
    if (pairs.size() < 4) { std::fprintf(stderr, "pairs truncated\n"); return 2; }
    uint32_t count = 0;
    std::memcpy(&count, pairs.data(), 4);
    if (4 + static_cast<size_t>(count) * 8 > pairs.size()) {
        std::fprintf(stderr, "pairs truncated\n");
        return 2;
    }

    std::vector<uint8_t> helperRaw;
    if (!ReadAll(argv[4], &helperRaw)) { std::fprintf(stderr, "cannot read helper output\n"); return 2; }
    if (helperRaw.size() < 4 + static_cast<size_t>(count) * 8) {
        std::fprintf(stderr, "helper output truncated\n");
        return 2;
    }
    uint32_t hCount = 0;
    std::memcpy(&hCount, helperRaw.data(), 4);
    if (hCount != count) {
        std::fprintf(stderr, "count mismatch: helper %u vs pairs %u\n", hCount, count);
        return 2;
    }

    size_t avail = pe.size() - lay.textRawPtr;
    size_t textLen = lay.textSize < avail ? lay.textSize : avail;
    const uint8_t* text = pe.data() + lay.textRawPtr;

    size_t bad = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t rva = 0, size = 0;
        std::memcpy(&rva, pairs.data() + 4 + i * 8, 4);
        std::memcpy(&size, pairs.data() + 8 + i * 8, 4);
        uint64_t helperHash = 0;
        std::memcpy(&helperHash, helperRaw.data() + 4 + i * 8, 8);

        uint64_t runtimeHash = 0;
        if (rva >= lay.textRva) {
            const uint32_t off0 = rva - lay.textRva;
            if (off0 < textLen) {
                uint32_t m = size;
                if (static_cast<uint64_t>(off0) + m > textLen) m = static_cast<uint32_t>(textLen - off0);
                NormHash::Context c;
                c.codeRva = rva; c.funcBegin = rva; c.funcEnd = rva + size;
                c.dataFloor = lay.dataFloor; c.imageSize = lay.imageSize;
                runtimeHash = NormHash::MaskedBodyHash(text + off0, m, c);
            }
        }
        if (runtimeHash != helperHash) {
            if (bad == 0) {
                std::printf("MISMATCH #%u rva=0x%X helper=%016llX runtime=%016llX\n",
                    i, rva,
                    static_cast<unsigned long long>(helperHash),
                    static_cast<unsigned long long>(runtimeHash));
            }
            ++bad;
        }
    }
    std::printf("checked %u, mismatched %zu\n", count, bad);
    return bad == 0 ? 0 : 1;
}
