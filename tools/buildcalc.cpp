// buildcalc：把 sidecar 构建里最贵的那几段搬到 C++。
//
// 目前只有 vices 模式（实测占整轮构建 49%）：
//   输入:  <I count>  + count × { <I rva><I size> }
//   输出:  <I count>  + count × { <I nVices> + nVices × { <I callIndex><I calleeIdx> } }
//
// 规则与 tools/container.py 的 compute_vices 完全一致：
//   · 解码窗口是**整个函数体**，逐条指令推进（HDE64 解不出即停，与 aobgen.Decoder 同）；
//   · 只认 5 字节的 E8（直接 call rel32），callIndex 是窗口内第几条 E8（1 起）；
//   · 目标必须精确等于某个函数起点，否则该 call 不计入（但仍占用 callIndex）；
//   · calleeIdx 是 callee 在输入函数表里的下标。
//
// 为什么值得用 C++：同样的活 Python 调 capstone 是每条指令数微秒，HDE64 是几十纳秒。
// 实测 DX11/DX12/GC 三模块 vices 合计约 247 秒，C++ 版应在 1~2 秒量级。

#include "../DllLoaderRuntime/NormHash.h"
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unordered_map>
#include <vector>
#include <algorithm>

#include "../third_party/hde/hde64.h"

namespace {

bool ReadFile(const char* path, std::vector<uint8_t>* out) {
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

// 读 PE 的映像布局：返回 .text 的 (rva, size)，以及整映像大小。
struct PeText { uint32_t rva = 0; uint32_t size = 0; uint32_t rawPtr = 0; uint32_t imageSize = 0; uint64_t imageBase = 0; bool ok = false; };

PeText ReadPeText(const std::vector<uint8_t>& pe) {
    PeText t;
    if (pe.size() < 0x200) return t;
    uint32_t e_lfanew = 0;
    std::memcpy(&e_lfanew, pe.data() + 0x3C, 4);
    if (static_cast<size_t>(e_lfanew) + 0x18 > pe.size()) return t;
    if (std::memcmp(pe.data() + e_lfanew, "PE\0\0", 4) != 0) return t;
    const size_t fh = static_cast<size_t>(e_lfanew) + 4;
    uint16_t nsec = 0, optSize = 0;
    std::memcpy(&nsec, pe.data() + fh + 2, 2);
    std::memcpy(&optSize, pe.data() + fh + 16, 2);
    const size_t opt = fh + 20;
    std::memcpy(&t.imageSize, pe.data() + opt + 56, 4);
    {
        uint16_t magic = 0;
        std::memcpy(&magic, pe.data() + opt + 24, 2);
        if (magic == 0x20B) std::memcpy(&t.imageBase, pe.data() + opt + 24, 8);
        else { uint32_t b32 = 0; std::memcpy(&b32, pe.data() + opt + 28, 4); t.imageBase = b32; }
    }    const size_t secOff = opt + optSize;
    for (uint16_t i = 0; i < nsec; ++i) {
        const size_t b = secOff + static_cast<size_t>(i) * 40;
        if (b + 40 > pe.size()) break;
        if (std::memcmp(pe.data() + b, ".text\0\0\0", 8) == 0) {
            uint32_t vsize = 0, va = 0, rawsize = 0, rawptr = 0;
            std::memcpy(&vsize, pe.data() + b + 8, 4);
            std::memcpy(&va, pe.data() + b + 12, 4);
            std::memcpy(&rawsize, pe.data() + b + 16, 4);
            std::memcpy(&rawptr, pe.data() + b + 20, 4);
            (void)rawsize;
            t.rva = va;
            t.size = vsize;
            t.rawPtr = rawptr;
        }
    }
    t.ok = (t.rva != 0 && t.size != 0);
    return t;
}

} // namespace


namespace uniqlen {

struct Layout {
    uint32_t textRva = 0, textSize = 0, textRawPtr = 0, imageSize = 0, dataFloor = 0;
    uint64_t imageBase = 0;   // 用于识别「基址寄存器 + RVA」寻址
    bool ok = false;
};

Layout ReadLayout(const std::vector<uint8_t>& pe) {
    Layout t;
    if (pe.size() < 0x200) return t;
    uint32_t e_lfanew = 0;
    std::memcpy(&e_lfanew, pe.data() + 0x3C, 4);
    if (static_cast<size_t>(e_lfanew) + 0x18 > pe.size()) return t;
    if (std::memcmp(pe.data() + e_lfanew, "PE\0\0", 4) != 0) return t;
    const size_t fh = static_cast<size_t>(e_lfanew) + 4;
    uint16_t nsec = 0, optSize = 0;
    std::memcpy(&nsec, pe.data() + fh + 2, 2);
    std::memcpy(&optSize, pe.data() + fh + 16, 2);
    const size_t opt = fh + 20;
    std::memcpy(&t.imageSize, pe.data() + opt + 56, 4);
    {
        uint16_t magic = 0;
        std::memcpy(&magic, pe.data() + opt + 24, 2);
        if (magic == 0x20B) std::memcpy(&t.imageBase, pe.data() + opt + 24, 8);
        else { uint32_t b32 = 0; std::memcpy(&b32, pe.data() + opt + 28, 4); t.imageBase = b32; }
    }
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

uint64_t Key8(const uint8_t* p) {
    uint64_t v = 0;
    std::memcpy(&v, p, 8);
    return v;
}

// 返回被完整解码覆盖的字节数；窗口尾部若是一条被截断的指令，调用方应把 n 截到这个
// 返回值（舍弃半条指令），而不是把它当通配——半条指令没有任何语义可言。
// 判断某个 disp32 是不是「.text 内的 RVA 跳转表」：把表的前几项读出来，
// 看它们是不是 RVA 且落在本函数体内（switch 的 case 标号就在函数里）。
// 结构体偏移不会有这种性质——它后面跟的是普通数据，不是指向本函数代码的 RVA。
bool LooksLikeRvaTable(const uint8_t* textBase, uint32_t textRva, uint32_t textLen,
                       uint32_t tableRva, uint32_t funcBegin, uint32_t funcEnd) {
    if (textBase == nullptr || tableRva < textRva) return false;
    const uint32_t off = tableRva - textRva;
    if (off + 8 > textLen) return false;          // 至少要有两项可读
    // 取前 4 项：跳转表的表项是「case 标号的 RVA」，必然落在 .text 内、且小于表自身
    // （表一律放在它服务的代码之后）。实测本版 72 张 jpt_ 表全部满足；取 2/3/4/5 项
    // 结论一致，说明这一性质与开关规模无关。
    // 不再要求「落在本函数体内」——叶子函数没有 .pdata 边界，那条判据会把它们漏掉。
    // 边界可信时（.pdata 里有这个函数），额外要求表项落在函数体内 —— 跳转表的
    // case 标号就在本函数里，这条能挡掉「相邻代码凑巧像表」的误判。
    // 叶子函数没有 .pdata 边界，退回只比大小（实测本版 72 张表里 11 张是这种）。
    const bool boundsKnown = funcEnd > funcBegin;
    uint32_t checked = 0;
    for (uint32_t i = 0; i < 4 && off + (i + 1) * 4 <= textLen; ++i) {
        uint32_t v = 0;
        std::memcpy(&v, textBase + off + i * 4, 4);
        if (!(v >= textRva && v < textRva + textLen)) return false;
        if (v >= tableRva) return false;
        if (boundsKnown && !(v >= funcBegin && v < funcEnd)) return false;
        ++checked;
    }
    return checked >= 2;
}

// 识别两级 switch 分派中的 byte 表：
//   movzx r32, byte [imageBase + index + disp1]
//   mov   r32, dword [imageBase + index*4 + disp2]
// 其中 disp2 指向 RVA 跳转表；此时 disp1 也是表地址，应通配。
// 单看 disp1 内容无法和普通 byte 数组/结构体偏移区分，必须看后续的 RVA 表访问。
bool LooksLikeByteDispatchTable(const uint8_t* code, size_t n, size_t off,
                                const hde64s& hs, uint8_t baseReg, uint32_t codeRva,
                                const uint8_t* textBase, uint32_t textRva, uint32_t textLen,
                                uint32_t funcBegin, uint32_t funcEnd) {
    if ((hs.flags & F_MODRM) == 0 || hs.modrm_mod == 3) return false;
    if ((hs.flags & F_SIB) == 0 || (hs.flags & F_DISP32) == 0) return false;
    if (hs.modrm_rm != 4) return false;
    // 当前指令必须是 byte 载入：movzx/movsx r32, r/m8
    size_t op = off;
    while (op < off + 15 && code[op] >= 0x40 && code[op] <= 0x4F) ++op;
    if (op + 1 >= off + 15 || code[op] != 0x0F ||
        (code[op + 1] != 0xB6 && code[op + 1] != 0xBE)) return false;
    const uint8_t index = static_cast<uint8_t>((hs.sib_index & 7) | (hs.rex_x << 3));
    const uint8_t curBase = static_cast<uint8_t>((hs.sib_base & 7) | (hs.rex_b << 3));
    if (index == 4 && hs.rex_x == 0) return false;
    if (curBase != baseReg) return false;
    const uint8_t dst = static_cast<uint8_t>((hs.modrm_reg & 7) | (hs.rex_r << 3));
    hde64s h2;
    // AOB 只存前 64 字节；第二条表访问可能在窗口外，必须用完整 .text 扫描。
    const size_t delta = (textBase != nullptr && codeRva >= textRva) ? (codeRva - textRva) : 0;
    const uint8_t* scan = (textBase != nullptr && delta < textLen) ? textBase + delta : code;
    const size_t scanLen = (textBase != nullptr && delta < textLen) ? (textLen - delta) : n;
    size_t q = off + hs.len;
    for (int step = 0; step < 6 && q < scanLen; ++step) {
        const unsigned int l2 = hde64_disasm(const_cast<uint8_t*>(scan) + q, &h2);
        if ((h2.flags & F_ERROR) != 0 || l2 == 0 || l2 > 15 || q + l2 > scanLen) break;
        if ((h2.flags & F_MODRM) != 0 && h2.modrm_mod != 3 &&
            (h2.flags & F_SIB) != 0 && (h2.flags & F_DISP32) != 0) {
            const uint8_t b2 = static_cast<uint8_t>((h2.sib_base & 7) | (h2.rex_b << 3));
            const uint8_t i2 = static_cast<uint8_t>((h2.sib_index & 7) | (h2.rex_x << 3));
            if (b2 == baseReg && i2 == dst && h2.sib_scale == 2) {
                size_t imm2 = 0;
                if (h2.flags & F_IMM8) imm2 = 1;
                else if (h2.flags & F_IMM16) imm2 = 2;
                else if (h2.flags & F_IMM32) imm2 = 4;
                else if (h2.flags & F_IMM64) imm2 = 8;
                if (imm2 + 4 <= l2) {
                    uint32_t d2 = 0;
                    std::memcpy(&d2, scan + q + l2 - imm2 - 4, 4);
                    if (LooksLikeRvaTable(textBase, textRva, textLen, d2, funcBegin, funcEnd)) return true;
                }
            }
        }
        q += l2;
    }
    return false;
}

size_t BuildMask(const uint8_t* code, size_t n, uint32_t codeRva,
               uint32_t funcBegin, uint32_t funcEnd, uint32_t dataFloor,
               uint32_t imageSize, std::vector<uint8_t>* out,
               const uint8_t* textBase = nullptr, uint32_t textRva = 0,
               uint32_t textLen = 0, uint64_t imageBase = 0) {
    out->assign(n, 0xFF);
    // baseAt[r] = 该寄存器被确认为「映像基址」的指令结束偏移（0 = 未知）。
    // 只有 基址寄存器 + RVA 的表访问才去碰跳转表判据，普通结构体访问不会被误伤。
    uint32_t baseAt[16] = {0};
    size_t off = 0;
    while (off < n) {
        hde64s hs;
        const unsigned int len = hde64_disasm(const_cast<uint8_t*>(code) + off, &hs);
        if (hs.flags & F_ERROR) break;
        if (len == 0 || len > 15 || off + len > n) break;

        size_t immBytes = 0, dispBytes = 0;
        if (hs.flags & F_IMM8) immBytes = 1;
        else if (hs.flags & F_IMM16) immBytes = 2;
        else if (hs.flags & F_IMM32) immBytes = 4;
        else if (hs.flags & F_IMM64) immBytes = 8;
        if (hs.flags & F_DISP8) dispBytes = 1;
        else if (hs.flags & F_DISP16) dispBytes = 2;
        else if (hs.flags & F_DISP32) dispBytes = 4;
        const size_t immOff = immBytes ? (len - immBytes) : 0;
        const size_t dispOff = (immBytes + dispBytes <= len) ? (len - immBytes - dispBytes) : 0;

        if (hs.flags & F_RELATIVE) {
            bool keep = false;
            if (funcEnd > funcBegin) {
                int64_t rel = 0;
                if (immBytes == 1) { int8_t v; std::memcpy(&v, code + off + immOff, 1); rel = v; }
                else if (immBytes == 2) { int16_t v; std::memcpy(&v, code + off + immOff, 2); rel = v; }
                else if (immBytes == 4) { int32_t v; std::memcpy(&v, code + off + immOff, 4); rel = v; }
                const int64_t tgt = static_cast<int64_t>(codeRva + off + len) + rel;
                keep = (tgt >= static_cast<int64_t>(funcBegin) &&
                        tgt <  static_cast<int64_t>(funcEnd));
            }
            if (!keep && immBytes != 0 && immBytes <= 4) {
                for (size_t k = 0; k < immBytes; ++k) (*out)[off + immOff + k] = 0x00;
            }
        }

        // lea rXX, [rip+disp] 且目标等于映像基址 -> 记 rXX 为基址寄存器。
        if ((hs.flags & F_MODRM) && hs.opcode == 0x8D && hs.modrm_mod == 0 &&
            hs.modrm_rm == 5 && (hs.flags & F_SIB) == 0 &&
            (hs.flags & F_DISP32) && imageBase != 0) {
            int32_t d = 0;
            std::memcpy(&d, code + off + dispOff, 4);
            // RIP 是「映像基址 + RVA」，所以目标要先加 imageBase 再比较
            const int64_t tgt = static_cast<int64_t>(imageBase) +
                static_cast<int64_t>(codeRva + off + len) + d;
            const uint8_t dst = static_cast<uint8_t>((hs.modrm_reg & 7) | (hs.rex_r << 3));
            // 注意：编译器取 __ImageBase 时，RIP 相对目标实际落在 PE 头区（imageBase+小偏移），
            // 不是精确的 imageBase。实测 GCC/LLVM 风格分派代码常写成 imageBase+0x40。
            // 之前用严格相等，导致这类基址寄存器没被识别，跳转表 disp32 被当成必配字节，
            // 换版本整体平移后 AOB 直接验不过（正确候选被否决）。
            const bool isImageBase = (tgt >= static_cast<int64_t>(imageBase)) &&
                                     (tgt < static_cast<int64_t>(imageBase) + 0x1000);
            baseAt[dst] = isImageBase ? static_cast<uint32_t>(off + len) : 0;
        }

        const bool hasModrm = (hs.flags & F_MODRM) != 0;
        const bool isMem = hasModrm && hs.modrm_mod != 3;
        if (isMem && (hs.flags & F_DISP32) && dispBytes == 4 && dataFloor != 0) {
            const bool ripRel = (hs.modrm_mod == 0) && (hs.modrm_rm == 5) && (hs.flags & F_SIB) == 0;
            const bool absSib = (hs.flags & F_SIB) && hs.modrm_mod == 0 && hs.sib_base == 5;
            (void)absSib;
            if (ripRel) {
                for (size_t k = 0; k < 4; ++k) (*out)[off + dispOff + k] = 0x00;
            } else {
                // 与 aobgen 一致：只按 disp32 的数值判断，不对 SIB 绝对寻址特殊处理。
                // 反例：mov rax, gs:[0x58] 的 disp 是 0x58，小于数据段下界，必须保留。
                int32_t disp = 0;
                std::memcpy(&disp, code + off + dispOff, 4);
                const bool inRange = !(disp < 0 || static_cast<uint32_t>(disp) >= 0x80000000u);
                // 注：switch 跳表/查表数组也被编译器塞进 .text，地址可能小于数据段下界，
                // 这条判据抓不到它们。试过用「带索引 + disp 落在映像内」补一刀，但
                // arr[i].field 同样是 [reg+reg*scale+小 disp32]，数值上区分不开，
                // 会把合法的字段偏移一起通配（判别力下降且不可测），所以回退。
                // 残留影响：约 0.13% 的配对 AOB 确认失败（fail-closed，不会错配）。
                // 判断基址寄存器是不是「映像基址」：只有这种情况 disp32 才是 RVA。
                uint8_t baseReg = 0xFF;
                if (hs.modrm_mod != 0 || hs.modrm_rm != 5) {          // 非 RIP 相对
                    if (hs.modrm_rm == 4 && (hs.flags & F_SIB)) {
                        baseReg = static_cast<uint8_t>((hs.sib_base & 7) | (hs.rex_b << 3));
                    } else {
                        baseReg = static_cast<uint8_t>((hs.modrm_rm & 7) | (hs.rex_b << 3));
                    }
                }
                const bool baseIsImageBase =
                    baseReg < 16 && baseAt[baseReg] != 0 &&
                    static_cast<uint32_t>(off) >= baseAt[baseReg] &&
                    static_cast<uint32_t>(off) - baseAt[baseReg] <= 64;
                if (inRange && static_cast<uint32_t>(disp) >= dataFloor) {
                    for (size_t k = 0; k < 4; ++k) (*out)[off + dispOff + k] = 0x00;
                } else if (inRange && baseIsImageBase && textBase != nullptr &&
                           (LooksLikeRvaTable(textBase, textRva, textLen,
                                              static_cast<uint32_t>(disp), funcBegin, funcEnd) ||
                            LooksLikeByteDispatchTable(code, n, off, hs, baseReg, codeRva,
                                                       textBase, textRva, textLen,
                                                       funcBegin, funcEnd))) {
                    // 代码用「映像基址 + RVA」访问放进 .text 的跳转表/分派表：
                    //   lea rdx, __ImageBase ; mov ecx,[rdx+rax*4+RVA]
                    // 两级 switch 的 byte 表：
                    //   movzx eax, byte [rdx+rax+RVA] ; mov ecx,[rdx+rax*4+RVA2]
                    // 普通结构体访问的基址不是映像基址，后续没有 RVA 表，不会被这条吃掉。
                    for (size_t k = 0; k < 4; ++k) (*out)[off + dispOff + k] = 0x00;
                }
            }
        }

        if ((hs.flags & F_IMM64) && (hs.flags & F_RELATIVE) == 0 && imageSize != 0 && immBytes == 8) {
            uint64_t v = 0;
            std::memcpy(&v, code + off + immOff, 8);
            if (v < imageSize) {
                for (size_t k = 0; k < 8; ++k) (*out)[off + immOff + k] = 0x00;
            }
        }
        off += len;
    }
    return off;
}

int Run(int argc, char** argv) {
    if (argc < 5) {
        std::fprintf(stderr, "usage: buildcalc uniqlen <pe> <input.bin> <output.bin>\n");
        return 2;
    }
    std::vector<uint8_t> pe;
    if (!ReadFile(argv[2], &pe)) return 2;
    const Layout lay = ReadLayout(pe);
    if (!lay.ok) { std::fprintf(stderr, "bad pe\n"); return 2; }

    size_t avail = pe.size() - lay.textRawPtr;
    size_t textLen = lay.textSize < avail ? lay.textSize : avail;
    if (textLen < 16) return 2;
    const uint8_t* text = pe.data() + lay.textRawPtr;
    const uint32_t total = static_cast<uint32_t>(textLen);

    // 8 字节窗口索引：按 key 排序的位置表
    std::vector<uint32_t> order;
    order.resize(textLen - 7);
    for (uint32_t i = 0; i < order.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
        return Key8(text + a) < Key8(text + b);
    });

    std::vector<uint8_t> in;
    if (!ReadFile(argv[3], &in)) return 2;
    if (in.size() < 4) return 2;
    uint32_t count = 0;
    std::memcpy(&count, in.data(), 4);
    if (4 + static_cast<size_t>(count) * 8 > in.size()) return 2;

    std::vector<uint8_t> out;
    out.resize(4);
    std::memcpy(out.data(), &count, 4);

    const size_t MAXLEN = 64;
    std::vector<uint8_t> mb, mm;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t rva = 0, size = 0;
        std::memcpy(&rva, in.data() + 4 + i * 8, 4);
        std::memcpy(&size, in.data() + 8 + i * 8, 4);
        uint8_t result = 0;
        if (rva >= lay.textRva && size != 0) {
            uint32_t off0 = rva - lay.textRva;
            if (off0 < total) {
                uint32_t bodyLen = size;
                if (static_cast<uint64_t>(off0) + bodyLen > total) bodyLen = total - off0;
                mb.clear(); mm.clear();
                size_t off = 0;
                while (off < bodyLen && mb.size() < MAXLEN) {
                    hde64s hs;
                    const unsigned int len = hde64_disasm(const_cast<uint8_t*>(text) + off0 + off, &hs);
                    if (hs.flags & F_ERROR) break;
                    if (len == 0 || len > 15 || off + len > bodyLen) break;
                    std::vector<uint8_t> im(len), mmask;
                    BuildMask(text + off0 + off, len, rva + static_cast<uint32_t>(off),
                              rva, rva + size, lay.dataFloor, lay.imageSize, &mmask,
                              text, lay.textRva, total, lay.imageBase);
                    mb.insert(mb.end(), text + off0 + off, text + off0 + off + len);
                    mm.insert(mm.end(), mmask.begin(), mmask.end());
                    off += len;
                }
                if (mb.size() >= 8) {
                    size_t bestS = 0, bestL = 0, k = 0;
                    while (k < mm.size()) {
                        if (mm[k]) {
                            size_t j = k;
                            while (j < mm.size() && mm[j]) ++j;
                            if (j - k > bestL) { bestS = k; bestL = j - k; }
                            k = j;
                        } else { ++k; }
                    }
                    if (bestL >= 8) {
                        const uint64_t key = Key8(mb.data() + bestS);
                        auto lo = std::lower_bound(order.begin(), order.end(), key,
                            [&](uint32_t pos, uint64_t kv) { return Key8(text + pos) < kv; });
                        auto hi = std::upper_bound(lo, order.end(), key,
                            [&](uint64_t kv, uint32_t pos) { return kv < Key8(text + pos); });
                        std::vector<uint32_t> cands;
                        cands.reserve(static_cast<size_t>(hi - lo));
                        for (auto it = lo; it != hi; ++it) {
                            const int64_t c = static_cast<int64_t>(*it) - static_cast<int64_t>(bestS);
                            if (c >= 0 && c + static_cast<int64_t>(mm.size()) <= total) {
                                cands.push_back(static_cast<uint32_t>(c));
                            }
                        }
                        if (!cands.empty()) {
                            if (cands.size() > 64) {
                                std::vector<std::pair<size_t, size_t>> segs;
                                size_t q = 0;
                                while (q < mm.size()) {
                                    if (mm[q]) {
                                        size_t j = q;
                                        while (j < mm.size() && mm[j]) ++j;
                                        segs.emplace_back(q, j);
                                        q = j;
                                    } else { ++q; }
                                }
                                std::vector<uint32_t> keep;
                                for (uint32_t c : cands) {
                                    bool ok = true;
                                    for (auto& sg : segs) {
                                        if (std::memcmp(text + c + sg.first, mb.data() + sg.first,
                                                        sg.second - sg.first) != 0) { ok = false; break; }
                                    }
                                    if (ok) keep.push_back(c);
                                }
                                cands.swap(keep);
                                if (cands.size() == 1) {
                                    result = static_cast<uint8_t>(mm.size() < MAXLEN ? mm.size() : MAXLEN);
                                }
                            }
                            if (result == 0) {
                                size_t kk = bestS + 8;
                                while (true) {
                                    if (cands.size() == 1) { result = static_cast<uint8_t>(kk); break; }
                                    if (kk >= mm.size() || kk >= MAXLEN) break;
                                    if (mm[kk]) {
                                        std::vector<uint32_t> keep;
                                        for (uint32_t c : cands) {
                                            if (text[c + kk] == mb[kk]) keep.push_back(c);
                                        }
                                        cands.swap(keep);
                                    }
                                    ++kk;
                                }
                                if (result == 0 && cands.size() == 1) {
                                    result = static_cast<uint8_t>(kk);
                                }
                            }
                        }
                    }
                }
            }
        }
        out.push_back(result);
    }

    FILE* fo = std::fopen(argv[4], "wb");
    if (fo == nullptr) return 2;
    const size_t wr = std::fwrite(out.data(), 1, out.size(), fo);
    std::fclose(fo);
    return wr == out.size() ? 0 : 2;
}

} // namespace uniqlen


namespace aobgen_cpp {

// aob 模式：生成 AOB 条目的 body + mask（对应 sidecar.run_aob 的逐函数循环）
//   输入:  <I count> + count × { <I rva><I ln> }
//   输出:  <I count> + count × { <I n> + body[n] + mask[n] }
// body 的通配位一律清零，与容器格式一致。
int Run(int argc, char** argv) {
    if (argc < 5) {
        std::fprintf(stderr, "usage: buildcalc aob <pe> <input.bin> <output.bin>\n");
        return 2;
    }
    std::vector<uint8_t> pe;
    if (!ReadFile(argv[2], &pe)) return 2;
    const uniqlen::Layout lay = uniqlen::ReadLayout(pe);
    if (!lay.ok) { std::fprintf(stderr, "bad pe\n"); return 2; }

    size_t avail = pe.size() - lay.textRawPtr;
    size_t textLen = lay.textSize < avail ? lay.textSize : avail;
    const uint8_t* text = pe.data() + lay.textRawPtr;

    std::vector<uint8_t> in;
    if (!ReadFile(argv[3], &in)) return 2;
    if (in.size() < 4) return 2;
    uint32_t count = 0;
    std::memcpy(&count, in.data(), 4);
    if (4 + static_cast<size_t>(count) * 12 > in.size()) return 2;

    std::vector<uint8_t> out;
    out.resize(4);
    std::memcpy(out.data(), &count, 4);

    // sidecar 传的 ln <= 64；aobgen 的 build_site_pattern 会略超 64 以保持指令完整，
    // 所以这里放宽到 256，由调用方决定要多少。
    const uint32_t MAX_AOB = 256;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t rva = 0, ln = 0;
        std::memcpy(&rva, in.data() + 4 + i * 12, 4);
        std::memcpy(&ln, in.data() + 8 + i * 12, 4);
        uint32_t funcEnd = 0;
        std::memcpy(&funcEnd, in.data() + 12 + i * 12, 4);
        uint32_t bs = ln < MAX_AOB ? ln : MAX_AOB;
        if (rva < lay.textRva) bs = 0;
        else {
            const uint32_t off0 = rva - lay.textRva;
            if (off0 >= textLen) bs = 0;
            else if (static_cast<uint64_t>(off0) + bs > textLen)
                bs = static_cast<uint32_t>(textLen - off0);
        }
        const uint32_t n = bs;
        if (n == 0) {
            const uint32_t zero = 0;
            const uint8_t* pz = reinterpret_cast<const uint8_t*>(&zero);
            out.insert(out.end(), pz, pz + 4);
            continue;
        }
        const uint32_t off0 = rva - lay.textRva;
        std::vector<uint8_t> body(text + off0, text + off0 + n);
        std::vector<uint8_t> mask;
        const size_t covered = uniqlen::BuildMask(text + off0, n, rva, rva, funcEnd,
                                                 lay.dataFloor, lay.imageSize, &mask,
                                                 text, lay.textRva, static_cast<uint32_t>(textLen), lay.imageBase);
        // 最后一条指令如果被窗口截断，直接舍弃，不进 AOB。
        const uint32_t n2 = static_cast<uint32_t>(covered < n ? covered : n);
        body.resize(n2);
        mask.resize(n2);
        // 长度头必须写截断后的长度，否则解析器按 n 读会错位。
        const uint8_t* pn = reinterpret_cast<const uint8_t*>(&n2);
        out.insert(out.end(), pn, pn + 4);
        for (uint32_t k = 0; k < n2; ++k) {
            if (mask[k] == 0) body[k] = 0;
        }
        out.insert(out.end(), body.begin(), body.end());
        out.insert(out.end(), mask.begin(), mask.end());
    }

    FILE* fo = std::fopen(argv[4], "wb");
    if (fo == nullptr) return 2;
    const size_t wr = std::fwrite(out.data(), 1, out.size(), fo);
    std::fclose(fo);
    return wr == out.size() ? 0 : 2;
}

} // namespace aobgen_cpp


namespace windowmode {

// window 模式：给"头部 64 字节不唯一"的函数找可唯一定位的滑窗偏移
//   输入:  <I count> + count × { <I rva><I size><I uniqLen> }
//   输出:  <I count> + count × <H windowOffset>
// 只处理 uniqLen == 0 且函数长度落在 [96, 640] 的那批，规则同
// sidecar.compute_window_offsets（沿指令边界滑、窗口必须 64 字节、
// 种子候选多于 64 个直接跳过）。
int Run(int argc, char** argv) {
    if (argc < 5) {
        std::fprintf(stderr, "usage: buildcalc window <pe> <input.bin> <output.bin>\n");
        return 2;
    }
    std::vector<uint8_t> pe;
    if (!ReadFile(argv[2], &pe)) return 2;
    const uniqlen::Layout lay = uniqlen::ReadLayout(pe);
    if (!lay.ok) { std::fprintf(stderr, "bad pe\n"); return 2; }

    size_t avail = pe.size() - lay.textRawPtr;
    size_t textLen = lay.textSize < avail ? lay.textSize : avail;
    if (textLen < 16) return 2;
    const uint8_t* text = pe.data() + lay.textRawPtr;
    const uint32_t total = static_cast<uint32_t>(textLen);

    std::vector<uint32_t> order(textLen - 7);
    for (uint32_t i = 0; i < order.size(); ++i) order[i] = i;
    std::sort(order.begin(), order.end(), [&](uint32_t a, uint32_t b) {
        return uniqlen::Key8(text + a) < uniqlen::Key8(text + b);
    });

    std::vector<uint8_t> in;
    if (!ReadFile(argv[3], &in)) return 2;
    if (in.size() < 4) return 2;
    uint32_t count = 0;
    std::memcpy(&count, in.data(), 4);
    if (4 + static_cast<size_t>(count) * 12 > in.size()) return 2;

    std::vector<uint8_t> out;
    out.resize(4);
    std::memcpy(out.data(), &count, 4);

    // 实测（lua 重载族）：函数前 155 字节完全相同、之后才因类型分叉，
    // MAX_BND=4 只试到最前几个指令边界，全落在相同区 -> 滑窗恒失败。
    // 放宽到前 256 字节、最多 64 个边界，短函数(min_body=16)也参与。
    const uint32_t WIN = 64, MAX_OFF = 256, MAX_BND = 64, MIN_BODY = 16, MAX_BODY = 640;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t rva = 0, size = 0, ul = 0;
        std::memcpy(&rva, in.data() + 4 + i * 12, 4);
        std::memcpy(&size, in.data() + 8 + i * 12, 4);
        std::memcpy(&ul, in.data() + 12 + i * 12, 4);
        uint16_t got = 0;
        if (ul == 0 && size >= MIN_BODY && size <= MAX_BODY &&
            rva >= lay.textRva && (rva - lay.textRva) < total) {
            const uint32_t off0 = rva - lay.textRva;
            // 指令边界（函数内，off 在 (0, MAX_OFF]）
            std::vector<uint32_t> bnds;
            size_t off = 0;
            while (off < size && off <= MAX_OFF && bnds.size() < MAX_BND) {
                hde64s hs;
                const unsigned int len = hde64_disasm(const_cast<uint8_t*>(text) + off0 + off, &hs);
                if (hs.flags & F_ERROR) break;
                if (len == 0 || len > 15) break;
                off += len;
                if (off > 0 && off <= MAX_OFF) bnds.push_back(static_cast<uint32_t>(off));
            }
            for (uint32_t o : bnds) {
                if (off0 + o >= total) break;
                // 窗口必须整段落在函数内：短函数的窗口一旦伸进下一个函数，
                // "唯一"描述的就是邻居的代码，跨版本毫无意义（实测 32 字节的
                // operator<< 滑到了 +30，窗口 94 字节全在邻居里）。
                if (o + WIN > size) break;
                uint32_t segLen = static_cast<uint32_t>(textLen - (off0 + o));
                if (segLen > WIN) segLen = WIN;
                std::vector<uint8_t> mb, mm;
                size_t q = 0;
                while (q < segLen) {
                    hde64s hs;
                    const unsigned int len = hde64_disasm(const_cast<uint8_t*>(text) + off0 + o + q, &hs);
                    if (hs.flags & F_ERROR) break;
                    if (len == 0 || len > 15 || q + len > segLen) break;
                    std::vector<uint8_t> one, mone;
                    uniqlen::BuildMask(text + off0 + o + q, len, rva + o + static_cast<uint32_t>(q),
                                       rva, rva + size, lay.dataFloor, lay.imageSize, &mone, text, lay.textRva, static_cast<uint32_t>(textLen), lay.imageBase);
                    mb.insert(mb.end(), text + off0 + o + q, text + off0 + o + q + len);
                    mm.insert(mm.end(), mone.begin(), mone.end());
                    q += len;
                    if (mb.size() >= WIN) break;
                }
                if (mb.size() < 32) continue;
                size_t ks = 0, kl = 0, k = 0;
                while (k < mm.size()) {
                    if (mm[k]) {
                        size_t j = k;
                        while (j < mm.size() && mm[j]) ++j;
                        if (j - k > kl) { ks = k; kl = j - k; }
                        k = j;
                    } else { ++k; }
                }
                if (kl < 8) continue;
                const uint64_t key = uniqlen::Key8(mb.data() + ks);
                auto lo = std::lower_bound(order.begin(), order.end(), key,
                    [&](uint32_t pos, uint64_t kv) { return uniqlen::Key8(text + pos) < kv; });
                auto hi = std::upper_bound(lo, order.end(), key,
                    [&](uint64_t kv, uint32_t pos) { return kv < uniqlen::Key8(text + pos); });
                if (static_cast<size_t>(hi - lo) > 64) continue;
                std::vector<std::pair<size_t, size_t>> runs;
                k = 0;
                while (k < mm.size()) {
                    if (mm[k]) {
                        size_t j = k;
                        while (j < mm.size() && mm[j]) ++j;
                        runs.emplace_back(k, j);
                        k = j;
                    } else { ++k; }
                }
                size_t cnt = 0;
                for (auto it = lo; it != hi; ++it) {
                    const int64_t pos = static_cast<int64_t>(*it) - static_cast<int64_t>(ks);
                    if (pos < 0 || pos + static_cast<int64_t>(mb.size()) > total) continue;
                    bool ok = true;
                    for (auto& r : runs) {
                        if (std::memcmp(text + pos + r.first, mb.data() + r.first,
                                        r.second - r.first) != 0) { ok = false; break; }
                    }
                    if (ok) {
                        ++cnt;
                        if (cnt > 1) break;
                    }
                }
                if (cnt == 1) { got = static_cast<uint16_t>(o); break; }
            }
        }
        const uint8_t* pg = reinterpret_cast<const uint8_t*>(&got);
        out.insert(out.end(), pg, pg + 2);
    }

    FILE* fo = std::fopen(argv[4], "wb");
    if (fo == nullptr) return 2;
    const size_t wr = std::fwrite(out.data(), 1, out.size(), fo);
    std::fclose(fo);
    return wr == out.size() ? 0 : 2;
}

} // namespace windowmode


namespace fullhash {

// fullhash 模式：整个函数体的归一化哈希（加分项，不作否决判据）
//   输入:  <I count> + count × { <I rva><I size> }
//   输出:  <I count> + count × <Q hash>
// 归一化 = 用与 AOB 完全相同的 mask 规则，通配位清零后对**整个函数体**做 FNV-1a64。
// 实测跨版本稳定率 99.07%（3000 对真值里 28 个变），变化几乎全部来自
// mov [reg+disp] 的结构体字段偏移——那是真实的数据布局改动，掩码救不了。
// 所以它只能当"相同则加分"，不能"不同则否决"。
int Run(int argc, char** argv) {
    if (argc < 5) {
        std::fprintf(stderr, "usage: buildcalc fullhash <pe> <input.bin> <output.bin>\n");
        return 2;
    }
    std::vector<uint8_t> pe;
    if (!ReadFile(argv[2], &pe)) return 2;
    const uniqlen::Layout lay = uniqlen::ReadLayout(pe);
    if (!lay.ok) { std::fprintf(stderr, "bad pe\n"); return 2; }
    size_t avail = pe.size() - lay.textRawPtr;
    size_t textLen = lay.textSize < avail ? lay.textSize : avail;
    const uint8_t* text = pe.data() + lay.textRawPtr;

    std::vector<uint8_t> in;
    if (!ReadFile(argv[3], &in)) return 2;
    if (in.size() < 4) return 2;
    uint32_t count = 0;
    std::memcpy(&count, in.data(), 4);
    if (4 + static_cast<size_t>(count) * 8 > in.size()) return 2;

    std::vector<uint8_t> out(4);
    std::memcpy(out.data(), &count, 4);
    const uint32_t MAX_BODY = 4096;
    std::vector<uint8_t> mask;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t rva = 0, size = 0;
        std::memcpy(&rva, in.data() + 4 + i * 8, 4);
        std::memcpy(&size, in.data() + 8 + i * 8, 4);
        uint64_t h = 0;
        if (rva >= lay.textRva && size != 0) {
            uint32_t off0 = rva - lay.textRva;
            if (off0 < textLen) {
                uint32_t n = size;
                if (static_cast<uint64_t>(off0) + n > textLen) n = static_cast<uint32_t>(textLen - off0);
                if (n > MAX_BODY) n = MAX_BODY;
                const size_t covered = uniqlen::BuildMask(text + off0, n, rva, rva, rva + size,
                                                        lay.dataFloor, lay.imageSize, &mask, text, lay.textRva, static_cast<uint32_t>(textLen), lay.imageBase);
                const uint32_t nn = static_cast<uint32_t>(covered < n ? covered : n);
                h = 0xcbf29ce484222325ull;
                for (uint32_t k = 0; k < nn; ++k) {
                    const uint8_t b = (mask[k] == 0) ? 0 : text[off0 + k];
                    h ^= b;
                    h *= 0x100000001b3ull;
                }
            }
        }
        const uint8_t* ph = reinterpret_cast<const uint8_t*>(&h);
        out.insert(out.end(), ph, ph + 8);
    }
    FILE* fo = std::fopen(argv[4], "wb");
    if (fo == nullptr) return 2;
    const size_t wr = std::fwrite(out.data(), 1, out.size(), fo);
    std::fclose(fo);
    return wr == out.size() ? 0 : 2;
}

} // namespace fullhash


namespace headhash {

// headhash 模式：批量算函数头归一化哈希（原 normhash_helper，已并入本工具）。
//   输入:  <I dataFloor><I imageSize> + n × { <I len><I rva><I funcBegin><I funcEnd> + bytes[len] }
//   输出: 每行一个 16 位大写十六进制
// len 上限 64（函数头窗口），超了就是输入坏了。
int Run(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: buildcalc headhash <input.bin>\n");
        return 2;
    }
    FILE* f = std::fopen(argv[2], "rb");
    if (f == nullptr) {
        std::fprintf(stderr, "cannot open %s\n", argv[2]);
        return 2;
    }
    uint32_t dataFloor = 0, imageSize = 0;
    if (std::fread(&dataFloor, 4, 1, f) != 1 || std::fread(&imageSize, 4, 1, f) != 1) {
        std::fclose(f);
        return 2;
    }
    std::vector<uint8_t> buf;
    uint32_t hdr[4];
    while (std::fread(&hdr[0], 4, 1, f) == 1) {
        const uint32_t len = hdr[0];
        if (std::fread(&hdr[1], 4, 1, f) != 1 || std::fread(&hdr[2], 4, 1, f) != 1 ||
            std::fread(&hdr[3], 4, 1, f) != 1) {
            std::fclose(f);
            return 2;
        }
        if (len == 0 || len > 64) {
            std::fclose(f);
            return 2;
        }
        buf.resize(len);
        if (std::fread(buf.data(), 1, len, f) != len) {
            std::fclose(f);
            return 2;
        }
        NormHash::Context ctx;
        ctx.codeRva = hdr[1];
        ctx.funcBegin = hdr[2];
        ctx.funcEnd = hdr[3];
        ctx.dataFloor = dataFloor;
        ctx.imageSize = imageSize;
        const uint64_t h = NormHash::NormalizedHeadHash(buf.data(), len, ctx);
        std::printf("%016llX\n", static_cast<unsigned long long>(h));
    }
    std::fclose(f);
    return 0;
}

} // namespace headhash

#include "matchmode.cpp"

int main(int argc, char** argv) {
    if (argc >= 2 && std::strcmp(argv[1], "match") == 0) {
        return matchmode::Run(argc, argv);
    }
    if (argc >= 2 && std::strcmp(argv[1], "uniqlen") == 0) {
        return uniqlen::Run(argc, argv);
    }
    if (argc >= 2 && std::strcmp(argv[1], "aob") == 0) {
        return aobgen_cpp::Run(argc, argv);
    }
    if (argc >= 2 && std::strcmp(argv[1], "window") == 0) {
        return windowmode::Run(argc, argv);
    }
    if (argc >= 2 && std::strcmp(argv[1], "fullhash") == 0) {
        return fullhash::Run(argc, argv);
    }
    if (argc >= 2 && std::strcmp(argv[1], "headhash") == 0) {
        return headhash::Run(argc, argv);
    }
    if (argc < 5 || std::strcmp(argv[1], "vices") != 0) {
        std::fprintf(stderr,
            "usage: buildcalc vices <pe_path> <input.bin> <output.bin>\n");
        return 2;
    }
    std::vector<uint8_t> pe;
    if (!ReadFile(argv[2], &pe)) { std::fprintf(stderr, "cannot read pe\n"); return 2; }
    const PeText t = ReadPeText(pe);
    if (!t.ok) { std::fprintf(stderr, "bad pe\n"); return 2; }

    std::vector<uint8_t> in;
    if (!ReadFile(argv[3], &in)) { std::fprintf(stderr, "cannot read input\n"); return 2; }
    if (in.size() < 4) { std::fprintf(stderr, "bad input\n"); return 2; }

    uint32_t count = 0;
    std::memcpy(&count, in.data(), 4);
    if (4 + static_cast<size_t>(count) * 8 > in.size()) {
        std::fprintf(stderr, "input truncated\n");
        return 2;
    }
    std::vector<uint32_t> rvas(count), sizes(count);
    for (uint32_t i = 0; i < count; ++i) {
        std::memcpy(&rvas[i], in.data() + 4 + i * 8, 4);
        std::memcpy(&sizes[i], in.data() + 8 + i * 8, 4);
    }

    // callee 查找表：函数起点 -> 下标
    std::unordered_map<uint32_t, uint32_t> funcIndex;
    funcIndex.reserve(count * 2);
    for (uint32_t i = 0; i < count; ++i) funcIndex.emplace(rvas[i], i);

    // 输出缓冲：先写占位 count，逐条追加
    std::vector<uint8_t> out;
    out.resize(4);
    std::memcpy(out.data(), &count, 4);

    const size_t textEnd = static_cast<size_t>(t.rva) + t.size;
    uint8_t vbuf[16];
    for (uint32_t i = 0; i < count; ++i) {
        const uint32_t rva = rvas[i];
        uint32_t size = sizes[i];
        if (static_cast<size_t>(rva) + size > textEnd) size = static_cast<uint32_t>(textEnd - rva);
        // RVA -> 文件偏移：pe 是原始文件缓冲，不是映射视图，必须按节表换算。
        if (size == 0 || rva < t.rva) {
            const uint32_t zero = 0;
            const uint8_t* p = reinterpret_cast<const uint8_t*>(&zero);
            out.insert(out.end(), p, p + 4);
            continue;
        }
        // E8 预筛：整段没有 0xE8 就一条 vice 都没有，完全不用解码。
        // 有就只解到"最后一条 0xE8 所在指令"结束（x86-64 指令最长 15 字节，
        // 留 16 字节余量）。全函数体扫描下这是主要的省时间点。
        const size_t fbase = static_cast<size_t>(t.rawPtr) + (rva - t.rva);
        size_t avail = pe.size() > fbase ? (pe.size() - fbase) : 0;
        if (avail > size) avail = size;
        if (avail == 0) {
            const uint32_t zero = 0;
            const uint8_t* pz = reinterpret_cast<const uint8_t*>(&zero);
            out.insert(out.end(), pz, pz + 4);
            continue;
        }
        // 有 E8（调用）或 8D（lea，取函数地址）才需要解码
        if (std::memchr(pe.data() + fbase, 0xE8, avail) == nullptr &&
            std::memchr(pe.data() + fbase, 0x8D, avail) == nullptr) {
            const uint32_t zero = 0;
            const uint8_t* pz = reinterpret_cast<const uint8_t*>(&zero);
            out.insert(out.end(), pz, pz + 4);
            continue;
        }
        size_t lastE8 = 0, last8D = 0;
        for (size_t k = avail; k-- > 0;) {
            const uint8_t b = pe.data()[fbase + k];
            if (b == 0xE8 && lastE8 == 0) lastE8 = k;
            if (b == 0x8D && last8D == 0) last8D = k;
            if (lastE8 != 0 && last8D != 0) break;
        }
        size_t scanLen = (lastE8 > last8D ? lastE8 : last8D) + 16;
        if (scanLen > avail) scanLen = avail;

        // vices 暂存（callIndex, calleeIdx）
        std::vector<std::pair<uint32_t, uint32_t>> vices;
        uint32_t callIndex = 0;
        uint32_t leaIndex = 0;
        size_t off = 0;
        while (off < scanLen) {
            const size_t fpos = static_cast<size_t>(t.rawPtr) + (rva - t.rva) + off;
            if (fpos >= pe.size()) break;
            size_t got = pe.size() - fpos;
            if (got > 15) got = 15;
            if (got > (scanLen - off)) got = scanLen - off;
            std::memcpy(vbuf, pe.data() + fpos, got);
            hde64s hs;
            const unsigned int len = hde64_disasm(vbuf, &hs);
            if (hs.flags & F_ERROR) break;
            if (len == 0 || len > 15) break;
            if (off + len > scanLen) break;
            if (len == 5 && vbuf[0] == 0xE8) {
                int32_t rel = 0;
                std::memcpy(&rel, vbuf + 1, 4);
                const uint32_t tgt = rva + static_cast<uint32_t>(off) + 5u + static_cast<uint32_t>(rel);
                ++callIndex;
                const auto it = funcIndex.find(tgt);
                if (it != funcIndex.end()) {
                    vices.emplace_back(callIndex, it->second);
                }
            } else if (hs.opcode == 0x8D && hs.modrm_mod == 0 && hs.modrm_rm == 5 &&
                       !getenv("BUILDCALC_NO_LEA") &&
                       (hs.flags & F_SIB) == 0 && (hs.flags & F_DISP32)) {
                // lea reg, [rip+disp]：取函数地址（注册回调 / 填表）。
                // 只认目标恰好是函数起点的；序号单独记，用最高位标记。
                size_t immBytes = 0;
                if (hs.flags & F_IMM64) immBytes = 8;
                else if (hs.flags & F_IMM32) immBytes = 4;
                else if (hs.flags & F_IMM16) immBytes = 2;
                else if (hs.flags & F_IMM8) immBytes = 1;
                if (len >= immBytes + 4) {
                    int32_t disp = 0;
                    std::memcpy(&disp, vbuf + len - immBytes - 4, 4);
                    const uint32_t tgt = rva + static_cast<uint32_t>(off) + len +
                        static_cast<uint32_t>(disp);
                    ++leaIndex;
                    const auto it = funcIndex.find(tgt);
                    if (it != funcIndex.end()) {
                        vices.emplace_back(leaIndex | 0x80000000u, it->second);
                    }
                }
            }
            off += len;
        }
        uint32_t n = static_cast<uint32_t>(vices.size());
        const uint8_t* pn = reinterpret_cast<const uint8_t*>(&n);
        out.insert(out.end(), pn, pn + 4);
        for (const auto& v : vices) {
            const uint8_t* pv = reinterpret_cast<const uint8_t*>(&v.first);
            out.insert(out.end(), pv, pv + 4);
            const uint8_t* pc = reinterpret_cast<const uint8_t*>(&v.second);
            out.insert(out.end(), pc, pc + 4);
        }
    }

    FILE* fo = std::fopen(argv[4], "wb");
    if (fo == nullptr) { std::fprintf(stderr, "cannot write output\n"); return 2; }
    const size_t wr = out.empty() ? 0 : std::fwrite(out.data(), 1, out.size(), fo);
    std::fclose(fo);
    if (wr != out.size()) { std::fprintf(stderr, "short write\n"); return 2; }
    return 0;
}
