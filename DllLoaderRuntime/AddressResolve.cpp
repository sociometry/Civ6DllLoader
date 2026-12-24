#include "pch.h"
#include "AddressResolve.h"

#include <windows.h>
#include <vector>
#include <cstdint>
#include <limits>
#include <mutex>

#include "ImageAddress.h"
#include "SymbolMatch.h"
#include "PristineImage.h"
#include "PluginBoundary.h"
#include "PluginDomain.h"
#include "Runtime.h"
#include "SafeProbe.h"
#include "../common/Logger.h"

// 从 Civ6DLLHookLoaderAPI.cpp 拆出（阶段 1；阶段 6 补入 5 个 *Impl）。
//
// 【命名】：本模块输出一律是地址，故叫 AddressResolve 而非 SymbolResolve。
// 符号名只是四条输入路径之一；符号库归 SymbolMatch。详见 AddressResolve.h。
//
// static 的取舍：
//   * ResolveSectionRva / *Core / *Impl / GetSymbolDb*Impl —— 外部链接
//     （HookAPI 表与其它模块要用）；
//   * ReadVTableSlotSafe / ExeMatchesAnchor / InternalToolApi —— 保持 static
//     （只被本 TU 调用；InternalToolApi 另外被同 TU 的 LoaderCore::* 调用）。

using namespace std;

namespace AddressResolve {

// 按段名（.text/.idata/.rdata/.data；PE 段名为 8 字节非 NUL 终止数组）定位镜像内段的
// RVA 与大小（大小 = max(SizeOfRawData, VirtualSize)）。找不到段返回 false。
bool ResolveSectionRva(HookImageId image, const char* sectionName,
    uintptr_t* outRva, size_t* outSize) {
    if (!sectionName || !outRva || !outSize) return false;
    HookImageInfo info{ sizeof(HookImageInfo) };
    if (!ImageAddress::GetInfo(image, &info) || info.base == 0) return false;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(info.base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<uint8_t*>(info.base) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    // 段名比较：name 以 NUL 结束，逐字节对比至多 8 字节；name 提前结束即匹配成功
    // （PE 惯例段名 NUL/空格填充；name 更长时须 8 字节精确相等）。
    auto nameMatches = [](const IMAGE_SECTION_HEADER& sh, const char* name) -> bool {
        for (int i = 0; i < 8; ++i) {
            if (sh.Name[i] != static_cast<unsigned char>(name[i])) return false;
            if (name[i] == '\0') return true;
        }
        return true;
    };

    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (!nameMatches(*sec, sectionName)) continue;
        const size_t size = sec->Misc.VirtualSize > sec->SizeOfRawData
            ? sec->Misc.VirtualSize : sec->SizeOfRawData;
        *outRva = sec->VirtualAddress;
        *outSize = size;
        return true;
    }
    return false;
}

// 内部分辨核心：不做插件边界校验、不加插件生命周期锁。
// Loader 自己（ResolveExeTarget / LoaderHooks / UiInject）走 Core；插件走母体的 *Impl。
// 这样游戏线程在 LoadDLL detour 里解析自家 hook 目标时，不会去拿那把可能被卡住的插件锁。
void* ResolveByRvaCore(HookImageId image, uintptr_t rva) {
    uintptr_t effectiveRva = rva;
    if (SymbolMatch::HasContext(image)) {
        // 有该模块的 sidecar 上下文：插件传入的是旧映像坐标，先矫正到当前映像。
        // 版本一致时 CorrectRva 为恒等映射。
        const uintptr_t corrected = SymbolMatch::CorrectRva(image, rva);
        if (corrected == 0) {
            Logger::Error("ResolveByRva: no pdata correction image=%u rva=0x%llX",
                static_cast<unsigned>(image), static_cast<unsigned long long>(rva));
            return nullptr;
        }
        effectiveRva = corrected;
    }
    void* result = ImageAddress::ResolveByRva(image, effectiveRva);
    if (!result && ImageAddress::IsLoaded(image)) {
        Logger::Error("ResolveByRva: rejected image=%u rva=0x%llX",
            static_cast<unsigned>(image),
            static_cast<unsigned long long>(effectiveRva));
    }
    return result;
}

// 内部核心：name 由调用方保证可读（Loader 用字面量 / 插件先抄写）。
void* ResolveByNameCore(HookImageId image, const char* nameSafe) {
    if (!ImageAddress::IsLoaded(image)) return nullptr;

    // 每个模块有各自 sidecar 上下文（容器：exe/GameCore 各自符号表）。
    if (!SymbolMatch::HasContext(image)) {
        Logger::Error("ResolveByName: no symbol database for image=%u name=%s",
            static_cast<unsigned>(image), nameSafe);
        return nullptr;
    }

    // SymbolMatch：sidecar 符号表存旧映像 RVA，按名矫正到当前映像后解析。
    const uintptr_t corrected = SymbolMatch::CorrectByName(image, nameSafe);
    if (corrected == 0) {
        Logger::Error("ResolveByName: no symbol for image=%u name=%s",
            static_cast<unsigned>(image), nameSafe);
        return nullptr;
    }
    void* result = ImageAddress::ResolveByRva(image, corrected);
    if (!result) {
        Logger::Log("ResolveByName: out-of-range RVA image=%u name=%s rva=0x%llX",
            static_cast<unsigned>(image), nameSafe,
            static_cast<unsigned long long>(corrected));
    }
    return result;
}

// 在 [text, text+size) 里找第 index 个命中（mask 0 位 = 通配），成功时写段内偏移。
//
// 算法：Boyer-Moore-Horspool，以 mask 里【最长的连续固定字节段】为种子。
//   * 种子之外的字节未必是通配（可能还有别的固定段），所以命中种子后仍要整体校验，
//     保证与朴素扫描逐字节等价；
//   * 全通配模式（种子长度为 0）退回朴素扫描；
//   * 命中表顺序与朴素扫描完全一致（按起点升序），index 语义不变。
//
// 实测（15.6 MB 的 .text，14 条真实 AOB）：10389 ms -> 791 ms，13.1 倍。
static bool FindPatternBmh(const uint8_t* text, size_t size,
    const std::vector<uint8_t>& bytes, const std::vector<uint8_t>& masks,
    uint32_t index, size_t* outOffset) {
    if (!text || !outOffset || bytes.empty() || masks.size() != bytes.size()) return false;
    if (index == 0) index = 1;
    const size_t n = bytes.size();
    if (size < n) return false;
    const size_t limit = size - n;         // 最大合法起点

    // 找最长固定段（0xFF 连续段）当 BMH 种子。
    size_t seedOff = 0;
    size_t seedLen = 0;
    for (size_t i = 0; i < n;) {
        if (masks[i] == 0xFF) {
            size_t j = i;
            while (j < n && masks[j] == 0xFF) ++j;
            if (j - i > seedLen) { seedLen = j - i; seedOff = i; }
            i = j;
        } else {
            ++i;
        }
    }

    if (seedLen == 0) {
        // 没有可用的固定字节段（整条模式全是通配）。这种模式极罕见，直接走原朴素
        // 路径，避免为它另立一套判断 —— 与旧实现逐字节等价，没有任何行为差异。
        uint32_t found = 0;
        for (size_t i = 0; i <= limit; ++i) {
            bool ok = true;
            for (size_t j = 0; j < n; ++j) {
                if ((text[i + j] & masks[j]) != bytes[j]) { ok = false; break; }
            }
            if (ok && ++found >= index) { *outOffset = i; return true; }
        }
        return false;
    }

    const uint8_t* seedBytes = bytes.data() + seedOff;

    // Horspool 跳表：以种子末字节为基准，默认跳 seedLen。
    size_t shift[256];
    for (size_t i = 0; i < 256; ++i) shift[i] = seedLen;
    for (size_t k = 0; k + 1 < seedLen; ++k) shift[seedBytes[k]] = seedLen - 1 - k;

    uint32_t found = 0;
    size_t pos = 0;                        // 种子在文本里的起点
    while (pos + seedLen <= size) {
        // 从种子末字节往前比。k 归零说明整个种子都匹配。
        size_t k = seedLen;
        while (k > 0 && text[pos + k - 1] == seedBytes[k - 1]) --k;
        if (k == 0) {
            // 种子命中：换算成整个模式的起点，再做一次整体校验。
            if (pos >= seedOff) {
                const size_t start = pos - seedOff;
                if (start <= limit) {
                    bool ok = true;
                    for (size_t j = 0; j < n; ++j) {
                        if ((text[start + j] & masks[j]) != bytes[j]) { ok = false; break; }
                    }
                    if (ok) {
                        ++found;
                        if (found >= index) { *outOffset = start; return true; }
                    }
                }
            }
            ++pos;                         // 命中后只能前进一格（可能有重叠匹配）
        } else {
            pos += shift[text[pos + seedLen - 1]];
        }
    }
    return false;
}


// ============================================================================
// AOB 多槽联立定位（data-slot AOB）
//
// 背景：GetRuleSet 这类"属性 getter 组"里多个函数体完全相同，唯一差别是
//   mov edx, cs:<全局>  引用的那个全局地址（AOB 里被通配）。全局本身在 .data
//   里是一片全 -1 的同值 dword 表，也没有名字。所以身份只能由"它由谁注册"决定：
//   sub_140005BB0: lea rcx,"RULESET"; call Register; mov cs:<全局>,eax
//
// 做法（全程 AOB + 运行时读字节，不依赖任何 RVA / 符号表）：
//   1) anchor AOB 定位注册函数（统一模板，会有几百处命中）；
//   2) 解它 lea 的 disp32 -> 字符串，校验内容 == "RULESET" 才认；
//   3) 解它 mov 的 disp32 -> 目标全局地址；
//   4) main AOB 的每个命中，解其 disp32 -> 该候选引用的全局，等于目标即胜出。
//
// AOB 分段约定：'|' 分段；每段至多一组 xx xx xx xx（disp32），且必须位于段末。
//   段末偏移 E - 段内 disp 偏移 D 就是该 RIP 相对指令的长度，target = hit + E + disp。
// ============================================================================

namespace {

// 一条 AOB 的解析结果：扁平模式 + 每组槽（段末 disp32）的偏移。
struct AobSlots {
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> masks;
    struct Slot { int dispOff; int insnEnd; };   // 段内 disp 偏移 / 段末偏移（= 指令长）
    std::vector<Slot> slots;
    bool ok = false;
    const char* err = nullptr;
};

AobSlots ParseAobSlots(const char* aob) {
    AobSlots r;
    if (!aob || !*aob) { r.err = "empty"; return r; }
    const char* p = aob;
    int segByte = 0;          // 段内字节计数
    int segStart = 0;         // 本段在整个模式里的起始 token 索引
    int curXxStart = -1;      // 段内 xx 组起始（段内偏移），-1=本段没有
    int curXxCount = 0;
    auto closeSeg = [&]() -> bool {
        if (curXxCount == 0) return true;               // 本段无 disp 槽
        if (curXxCount != 4) { r.err = "xx group must be 4 bytes"; return false; }
        if (curXxStart + 4 != segByte) { r.err = "xx group must end its segment"; return false; }
        // 槽偏移按【整个模式】计（SolveSlot 拿到的是模式命中起点，不是段起点）。
        r.slots.push_back({ segStart + curXxStart, segStart + segByte });
        return true;
    };
    for (;;) {
        while (*p == ' ' || *p == '\t' || *p == ',' || *p == '\n' || *p == '\r') ++p;
        if (!*p) break;
        if (*p == '|') {
            if (!closeSeg()) return r;
            curXxStart = -1; curXxCount = 0; segByte = 0;
            segStart = static_cast<int>(r.bytes.size());
            ++p; continue;
        }
        const char c0 = p[0], c1 = p[1];
        if (!c0 || !c1) { r.err = "odd token"; return r; }
        if (c1 == ' ' || c1 == '\t' || c1 == ',' || c1 == '|' || c1 == '\n' || c1 == '\r') {
            r.err = "tokens must be two chars"; return r;
        }
        uint8_t byte = 0, mask = 0;
        bool isXx = false, bad = false;
        for (int k = 0; k < 2; ++k) {
            const char c = (k == 0) ? c0 : c1;
            byte = static_cast<uint8_t>(byte << 4);
            mask = static_cast<uint8_t>(mask << 4);
            if (c == '?') continue;                                  // 半字节通配
            if (c == 'x' || c == 'X') { isXx = true; continue; }      // 整字节槽（不比较）
            int v = -1;
            if (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            if (v < 0) { bad = true; break; }
            byte = static_cast<uint8_t>(byte | v);
            mask = static_cast<uint8_t>(mask | 0xF);
        }
        if (bad) { r.err = "invalid char"; return r; }
        if (isXx) {
            if (curXxStart < 0) curXxStart = segByte;
            ++curXxCount;
            mask = 0;  // xx 与 ?? 一样按通配比较，区别只在槽语义
        }
        r.bytes.push_back(byte);
        r.masks.push_back(mask);
        ++segByte;
        p += 2;
    }
    if (!closeSeg()) return r;
    r.ok = !r.bytes.empty();
    if (!r.ok) r.err = "empty pattern";
    return r;
}

// 收集某段内全部命中（段内偏移，升序）。
bool CollectPatternHits(const uint8_t* text, size_t size,
    const std::vector<uint8_t>& bytes, const std::vector<uint8_t>& masks,
    std::vector<size_t>& out, size_t maxHits) {
    out.clear();
    if (!text || bytes.empty() || masks.size() != bytes.size()) return false;
    const size_t n = bytes.size();
    if (size < n) return false;
    // 以最长固定段做种子（同 FindPatternBmh 的思路），全通配时退回朴素。
    size_t seedOff = 0, seedLen = 0;
    for (size_t i = 0; i < n;) {
        if (masks[i] == 0xFF) {
            size_t j = i;
            while (j < n && masks[j] == 0xFF) ++j;
            if (j - i > seedLen) { seedLen = j - i; seedOff = i; }
            i = j;
        } else {
            ++i;
        }
    }
    const size_t limit = size - n;
    auto verifyAt = [&](size_t start) {
        for (size_t j = 0; j < n; ++j) {
            if ((text[start + j] & masks[j]) != bytes[j]) return false;
        }
        return true;
    };
    if (seedLen == 0) {
        for (size_t i = 0; i <= limit; ++i) {
            if (verifyAt(i)) { out.push_back(i); if (out.size() >= maxHits) break; }
        }
        return true;
    }
    const uint8_t* seedBytes = bytes.data() + seedOff;
    size_t shift[256];
    for (size_t i = 0; i < 256; ++i) shift[i] = seedLen;
    for (size_t k = 0; k + 1 < seedLen; ++k) shift[seedBytes[k]] = seedLen - 1 - k;
    size_t pos = 0;
    while (pos + seedLen <= size) {
        size_t k = seedLen;
        while (k > 0 && text[pos + k - 1] == seedBytes[k - 1]) --k;
        if (k == 0) {
            if (pos >= seedOff) {
                const size_t start = pos - seedOff;
                if (start <= limit && verifyAt(start)) {
                    out.push_back(start);
                    if (out.size() >= maxHits) break;
                }
            }
            ++pos;
        } else {
            pos += shift[text[pos + seedLen - 1]];
        }
    }
    return true;
}

// 在 [start, end) 里数第 callIndex 条【直接 call rel32（E8）】，返回其目标地址。
//
// 不用 .pdata 判断"目标是不是函数"：x64 的 .pdata 只收录需要 unwind 的函数，
// 纯叶子函数可以完全没有条目，拿它校验会漏掉合法的 call 目标。
// 判定只靠调用方给的 calleeAob —— 它描述的就是"目标函数开头长什么样"。
bool FindDirectCallTarget(const uint8_t* text, size_t textSize, uintptr_t textVa,
    uintptr_t startVa, uintptr_t endVa, uint32_t callIndex, uintptr_t* outTarget) {
    if (!outTarget || callIndex == 0) return false;
    if (startVa < textVa || endVa > textVa + textSize || endVa <= startVa) return false;
    const uint8_t* p = text + (startVa - textVa);
    const size_t n = static_cast<size_t>(endVa - startVa);
    uint32_t found = 0;
    for (size_t i = 0; i + 5 <= n; ++i) {
        if (p[i] != 0xE8) continue;
        int32_t rel = 0;
        memcpy(&rel, p + i + 1, sizeof(rel));
        const intptr_t target = static_cast<intptr_t>(startVa + i + 5) + static_cast<intptr_t>(rel);
        if (target <= 0) continue;
        const uintptr_t t = static_cast<uintptr_t>(target);
        if (t < textVa || t >= textVa + textSize) continue;   // 只接受落在 .text 的
        if (++found == callIndex) { *outTarget = t; return true; }
    }
    return false;
}

// 扫窗口内【全部】直接 call，任一目标处匹配 calleeAob 即返回该目标。
// 这是 callIndex 未命中时的兜底：call 序号会因编译优化漂移，但"调用了谁"不变。
bool FindAnyCallMatching(const uint8_t* text, size_t textSize, uintptr_t textVa,
    uintptr_t startVa, uintptr_t endVa, const AobSlots& callee, uintptr_t* outTarget) {
    if (!outTarget) return false;
    if (startVa < textVa || endVa > textVa + textSize || endVa <= startVa) return false;
    const uint8_t* p = text + (startVa - textVa);
    const size_t n = static_cast<size_t>(endVa - startVa);
    for (size_t i = 0; i + 5 <= n; ++i) {
        if (p[i] != 0xE8) continue;
        int32_t rel = 0;
        memcpy(&rel, p + i + 1, sizeof(rel));
        const intptr_t target = static_cast<intptr_t>(startVa + i + 5) + static_cast<intptr_t>(rel);
        if (target <= 0) continue;
        const uintptr_t t = static_cast<uintptr_t>(target);
        if (t < textVa || t >= textVa + textSize) continue;
        const size_t tOff = static_cast<size_t>(t - textVa);
        if (tOff + callee.bytes.size() > textSize) continue;
        bool ok = true;
        for (size_t k = 0; k < callee.bytes.size(); ++k) {
            if ((text[tOff + k] & callee.masks[k]) != callee.bytes[k]) { ok = false; break; }
        }
        if (ok) { *outTarget = t; return true; }
    }
    return false;
}

// 解一组槽：hit(段基址) + insnEnd + disp32 -> 目标绝对地址。
bool SolveSlot(const uint8_t* hit, const AobSlots::Slot& s, uintptr_t* out) {
    int32_t disp = 0;
    memcpy(&disp, hit + s.dispOff, sizeof(disp));
    const intptr_t delta = static_cast<intptr_t>(s.insnEnd) + static_cast<intptr_t>(disp);
    const uintptr_t base = reinterpret_cast<uintptr_t>(hit);
    if (delta >= 0) {
        *out = base + static_cast<uintptr_t>(delta);
        return true;
    }
    const uintptr_t back = static_cast<uintptr_t>(-delta);
    if (back > base) return false;
    *out = base - back;
    return true;
}

// 读 C 字符串（有限长度）；不可读或超长返回 false。
bool ReadAsciiAt(uintptr_t addr, char* buf, size_t cap) {
    if (!buf || cap < 2) return false;
    if (!Runtime::IsReadableSpan(reinterpret_cast<const void*>(addr), 1)) return false;
    const char* p = reinterpret_cast<const char*>(addr);
    size_t i = 0;
    for (; i + 1 < cap; ++i) {
        if (!Runtime::IsReadableSpan(p + i, 1)) return false;
        const char c = p[i];
        if (c == '\0') { buf[i] = '\0'; return true; }
        buf[i] = c;
    }
    buf[cap - 1] = '\0';
    return true;
}

}  // namespace

// 内部核心：pattern 由调用方保证可读（Loader 用字面量 / 插件先抄写）。
void* ResolveByPatternCore(HookImageId image, const char* pattern, HookImageSection section,
    uint32_t index) {
    if (index == 0) index = 1;   // 0 视为默认首命中
    // 解析 AOB："48 8B ?? ?? 74 ?? E8"（?? 整字节通配，也支持单 nibble 如 4?）。
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> masks;
    const char* p = pattern;
    for (;;) {
        while (*p == ' ' || *p == '\t' || *p == ',') ++p;
        if (!*p) break;
        uint8_t byte = 0, mask = 0;
        for (int nib = 0; nib < 2; ++nib) {
            // '?' 也占一个半字节；必须同样移位，否则 4? 会被解析成 ?4。
            byte = static_cast<uint8_t>(byte << 4);
            mask = static_cast<uint8_t>(mask << 4);
            const char c = *p;
            if (c == '?') {
                ++p;
            } else if (c >= '0' && c <= '9') {
                byte = static_cast<uint8_t>(byte | (c - '0'));
                mask = static_cast<uint8_t>(mask | 0xF);
                ++p;
            } else if (c >= 'a' && c <= 'f') {
                byte = static_cast<uint8_t>(byte | (c - 'a' + 10));
                mask = static_cast<uint8_t>(mask | 0xF);
                ++p;
            } else if (c >= 'A' && c <= 'F') {
                byte = static_cast<uint8_t>(byte | (c - 'A' + 10));
                mask = static_cast<uint8_t>(mask | 0xF);
                ++p;
            } else {
                Logger::Error("ResolveByPattern: invalid char '%c' in pattern \"%s\"", c, pattern);
                return nullptr;
            }
        }
        bytes.push_back(byte);
        masks.push_back(mask);
    }
    if (bytes.empty()) {
        Logger::Log("ResolveByPattern: empty pattern \"%s\"", pattern);
        return nullptr;
    }

    // 定位搜索范围（kSectionImage = 整个镜像；否则按段定位）。
    HookImageInfo info{ sizeof(HookImageInfo) };
    if (!ImageAddress::GetInfo(image, &info) || info.base == 0) {
        Logger::Log("ResolveByPattern: image not loaded image=%u",
            static_cast<unsigned>(image));
        return nullptr;
    }
    uintptr_t searchBase = info.base;
    size_t searchSize = info.imageSize;
    if (section != kSectionImage) {
        const char* sectionName = nullptr;
        switch (section) {
            case kSectionText:  sectionName = ".text";  break;
            case kSectionIdata: sectionName = ".idata"; break;
            case kSectionRdata: sectionName = ".rdata"; break;
            case kSectionData:  sectionName = ".data";  break;
            default: break;
        }
        if (!sectionName) {
            Logger::Error("ResolveByPattern: unknown section=%d image=%u",
                static_cast<int>(section), static_cast<unsigned>(image));
            return nullptr;
        }
        uintptr_t sectionRva = 0;
        size_t sectionSize = 0;
        if (!ResolveSectionRva(image, sectionName, &sectionRva, &sectionSize)) {
            Logger::Error("ResolveByPattern: section %s not found image=%u",
                sectionName, static_cast<unsigned>(image));
            return nullptr;
        }
        const size_t avail = sectionRva < info.imageSize ? info.imageSize - sectionRva : 0;
        if (sectionSize > avail) sectionSize = avail;  // 防御：不越出映像映射
        searchBase = info.base + sectionRva;
        searchSize = sectionSize;
    }
    if (searchSize < bytes.size()) {
        Logger::Log("ResolveByPattern: pattern longer than region image=%u section=%d len=%zu",
            static_cast<unsigned>(image), static_cast<int>(section), bytes.size());
        return nullptr;
    }

    // PE 头声明的 SizeOfImage 不保证整段都已提交：声明值大于实际提交页时，线性扫描会读到
    // 未提交/守卫页，这里是裸指针访问且没有 SEH，一次访问违例就是整个游戏进程崩溃。
    // 扫描前对范围走一次 VirtualQuery（对任意地址都安全），不可读就拒绝（失败即关闭）。
    if (!Runtime::IsReadableSpan(reinterpret_cast<const void*>(searchBase), searchSize)) {
        Logger::Log("ResolveByPattern: region unreadable image=%u section=%d base=%p size=%zu",
            static_cast<unsigned>(image), static_cast<int>(section),
            reinterpret_cast<const void*>(searchBase), searchSize);
        return nullptr;
    }

    // 线性搜索第 index 个命中（mask 0 位 = 通配）。多命中场景由调用方用 index 消歧：
    // 例如 GetRuleSet 那种函数体完全相同的兄弟函数，只能靠升序命中表的位置区分。
    //
    // 优先扫【磁盘映像】：MinHook 会把已 hook 的函数入口改写成 5 字节 jmp，之后再扫
    // 内存就找不到那些"包含函数入口"的 AOB 了（LoadDLL / UnloadDLL / LoadUI /
    // LuaExposureRegister 四条都会失效）。文件里的字节不会被改写。
    // PristineImage 自带"文件段与内存段逐字节相同"的校验，不满足就返回 false，
    // 这里自然回退到内存扫描 —— 所以这条路径不改变任何语义。
    size_t hitOffset = 0;
    bool hit = false;
    bool fromFile = false;

    if (section != kSectionImage) {
        // 磁盘视图按段 RVA 取（上面已按段名解析出 searchBase - info.base 就是该段 RVA）。
        const uint8_t* fbytes = nullptr;
        size_t fsize = 0;
        if (PristineImage::GetSectionByRva(image, searchBase - info.base, searchSize,
                                           &fbytes, &fsize) &&
            fsize >= searchSize) {
            hit = FindPatternBmh(fbytes, fsize, bytes, masks, index, &hitOffset);
            fromFile = hit;
        }
    }

    if (!hit) {
        const uint8_t* basePtr = reinterpret_cast<const uint8_t*>(searchBase);
        hit = FindPatternBmh(basePtr, searchSize, bytes, masks, index, &hitOffset);
        fromFile = false;
    }

    if (!hit) {
        Logger::Log("ResolveByPattern: no hit image=%u section=%d index=%u pattern=\"%s\"",
            static_cast<unsigned>(image), static_cast<int>(section), index, pattern);
        return nullptr;
    }

    // 注意：hitOffset 是【段内偏移】，必须加上段基址才是 RVA。
    // 旧写法只打偏移，日志里会出现 "hit rva=0x93F522" 这种看着像 RVA
    // 实际比真实地址小 0xF90000 的假地址，排查时极易被误导。
    Logger::Log("ResolveByPattern: hit image=%u section=%d rva=0x%llX index=%u src=%s",
        static_cast<unsigned>(image), static_cast<int>(section),
        static_cast<unsigned long long>(searchBase - info.base + hitOffset), index,
        fromFile ? "file" : "mem");
    return const_cast<uint8_t*>(reinterpret_cast<const uint8_t*>(searchBase) + hitOffset);
}

// AOB 联立定位（data-slot）：用 anchor AOB 解出目标全局，再用 main AOB 的命中
// 逐候选解全局比对，选出引用了同一全局的那个命中。全程 AOB + 读字节，不查 RVA/符号。
//
//   mainAob    : 主 AOB（候选函数；每段至多一组 disp32，段末）
//   anchorAob  : 锚定"注册函数"的 AOB（两段槽：0=lea 字符串，1=mov 全局）
//   anchorString: 可选；非空时校验 anchor 的 lea 指向的串内容必须等于它
//
// 返回：main AOB 里引用目标全局的那个命中（函数起点），找不到返回 nullptr。
void* ResolveAobGlobalCore(HookImageId image, const char* mainAob,
    const char* anchorAob, const char* anchorString) {
    if (image == kHookImageInvalid || !mainAob || !*mainAob) return nullptr;
    if (!anchorAob || !*anchorAob) return nullptr;

    AobSlots mainSlots = ParseAobSlots(mainAob);
    AobSlots anchorSlots = ParseAobSlots(anchorAob);
    if (!mainSlots.ok) {
        Logger::Error("ResolveAobGlobal: main AOB invalid (%s)", mainSlots.err ? mainSlots.err : "?");
        return nullptr;
    }
    if (!anchorSlots.ok) {
        Logger::Error("ResolveAobGlobal: anchor AOB invalid (%s)", anchorSlots.err ? anchorSlots.err : "?");
        return nullptr;
    }
    if (mainSlots.slots.size() != 1 || anchorSlots.slots.size() != 2) {
        Logger::Error("ResolveAobGlobal: slot count main=%zu anchor=%zu (expect 1 / 2)",
            mainSlots.slots.size(), anchorSlots.slots.size());
        return nullptr;
    }

    // 只在 .text 里找（两条 AOB 都是代码）。
    HookImageInfo info{ sizeof(HookImageInfo) };
    if (!ImageAddress::GetInfo(image, &info) || info.base == 0) return nullptr;
    uintptr_t textRva = 0;
    size_t textSize = 0;
    if (!ResolveSectionRva(image, ".text", &textRva, &textSize)) return nullptr;
    const size_t avail = textRva < info.imageSize ? info.imageSize - textRva : 0;
    if (textSize > avail) textSize = avail;
    const uint8_t* memText = reinterpret_cast<const uint8_t*>(info.base + textRva);
    const uint8_t* text = memText;
    bool useFile = false;
    // 优先磁盘映像：hook 会把入口改写成 5 字节 jmp，改了就扫不到包含入口的 AOB。
    const uint8_t* fbytes = nullptr;
    size_t fsize = 0;
    if (PristineImage::GetSectionByRva(image, textRva, textSize, &fbytes, &fsize) && fsize >= textSize) {
        text = fbytes;
        useFile = true;
    }
    if (!useFile && !Runtime::IsReadableSpan(memText, textSize)) {
        Logger::Log("ResolveAobGlobal: .text unreadable image=%u", static_cast<unsigned>(image));
        return nullptr;
    }

    // ---- 1) anchor：找注册函数，解出它写入的全局 ----
    std::vector<size_t> anchorHits;
    if (!CollectPatternHits(text, textSize, anchorSlots.bytes, anchorSlots.masks, anchorHits, 8192)) {
        return nullptr;
    }
    uintptr_t targetGlobal = 0;
    bool haveGlobal = false;
    int stringChecked = 0;
    for (size_t off : anchorHits) {
        const uint8_t* hit = text + off;
        // 槽 0 = lea 的 disp32 -> 字符串
        if (anchorString && *anchorString) {
            uintptr_t strAddr = 0;
            if (!SolveSlot(hit, anchorSlots.slots[0], &strAddr)) continue;
            char buf[512];
            if (!ReadAsciiAt(strAddr, buf, sizeof(buf))) continue;
            ++stringChecked;
            if (strcmp(buf, anchorString) != 0) continue;
        }
        // 槽 1 = mov 的 disp32 -> 全局
        uintptr_t g = 0;
        if (!SolveSlot(hit, anchorSlots.slots[1], &g)) continue;
        if (g < info.base || g - info.base >= info.imageSize) continue;
        targetGlobal = g;
        haveGlobal = true;
        break;
    }
    if (!haveGlobal) {
        Logger::Log("ResolveAobGlobal: anchor miss image=%u anchorHits=%zu strings=%d want=\"%s\"",
            static_cast<unsigned>(image), anchorHits.size(), stringChecked,
            anchorString ? anchorString : "");
        return nullptr;
    }

    // ---- 2) main：候选各自解全局，取等于目标者 ----
    std::vector<size_t> mainHits;
    if (!CollectPatternHits(text, textSize, mainSlots.bytes, mainSlots.masks, mainHits, 8192)) {
        return nullptr;
    }
    int examined = 0;
    for (size_t off : mainHits) {
        const uint8_t* hit = text + off;
        uintptr_t g = 0;
        if (!SolveSlot(hit, mainSlots.slots[0], &g)) continue;
        ++examined;
        if (g != targetGlobal) continue;
        uintptr_t result = info.base + textRva + off;
        Logger::Log("ResolveAobGlobal: hit image=%u candidates=%zu rva=0x%llX global=0x%llX src=%s",
            static_cast<unsigned>(image), mainHits.size(),
            static_cast<unsigned long long>(textRva + off),
            static_cast<unsigned long long>(targetGlobal - info.base),
            useFile ? "file" : "mem");
        return reinterpret_cast<void*>(result);
    }
    Logger::Log("ResolveAobGlobal: no candidate matches global image=%u candidates=%zu examined=%d",
        static_cast<unsigned>(image), mainHits.size(), examined);
    return nullptr;
}

// AOB 联立（vice）定位：主 AOB 的每个候选，在【函数体】内数第 callIndex 条
// 直接 call rel32（E8），解出 callee 地址，在该地址处定点比对 calleeAob；
// 全部 vice 约束都满足的候选才胜出。
//
// 语义就是"第几条直接调用指向谁"——call 序号在版本间比字节偏移稳定得多，
// 不依赖 RVA / 符号库，也不需要人工在主 AOB 里标 disp32 位置。
//
// 函数体范围：优先 .pdata（Begin/End）；thunk 无 .pdata 条目时退化为从候选起
// 最多 kThunkScanMax 字节（遇 ret/jmp 由扫描自然停在被调用的目标上）。
namespace {
// 从 start 起找函数尾：连续 0xCC（int3）填充是 MSVC 的函数间分隔。
// 不用 .pdata（叶子函数可能没有条目）；返回截断后的窗口末尾（至少 start+1）。
uintptr_t TruncateAtPadding(const uint8_t* text, size_t textSize, uintptr_t textVa,
    uintptr_t startVa, uintptr_t maxEnd) {
    if (startVa < textVa) return maxEnd;
    const size_t off = static_cast<size_t>(startVa - textVa);
    if (off + 8 > textSize) return maxEnd;
    const uint8_t* p = text + off;
    size_t n = static_cast<size_t>(maxEnd - startVa);
    if (n > textSize - off) n = textSize - off;
    for (size_t i = 0; i + 2 < n; ++i) {
        if (p[i] == 0xCC && p[i + 1] == 0xCC) return startVa + i;
    }
    return maxEnd;
}

// 目标处是否匹配 callee AOB。
bool CalleeMatches(const uint8_t* text, size_t textSize, uintptr_t textVa,
    uintptr_t target, const AobSlots& callee) {
    if (target < textVa) return false;
    const size_t tOff = static_cast<size_t>(target - textVa);
    if (tOff + callee.bytes.size() > textSize) return false;
    for (size_t k = 0; k < callee.bytes.size(); ++k) {
        if ((text[tOff + k] & callee.masks[k]) != callee.bytes[k]) return false;
    }
    return true;
}
}  // namespace

// 读 [vtable + index*8] 的槽函数指针。本函数无 C++ 对象（无展开要求），可用 SEH 兜底。
static void* ReadVTableSlotSafe(void* vtable, uint32_t index) {
    if (!vtable) return nullptr;
    void* slotFunc = nullptr;
    const void* slotAddr = reinterpret_cast<const void*>(
        reinterpret_cast<uintptr_t>(vtable) + static_cast<uintptr_t>(index) * 8);
    if (!SafeProbe::TryReadPtr(slotAddr, &slotFunc)) return nullptr;
    return slotFunc;
}

// ---------------- ResolveByVTable（按 vtable 符号 + 槽序号解析虚函数） ----------------
// 内部核心：vtableSymbol 由调用方保证可读。
void* ResolveByVTableCore(HookImageId image, const char* vtableSymbol, uint32_t index) {
    uint32_t vtableRva = 0;
    uint32_t slotCount = 0;
    if (!SymbolMatch::CorrectVTableByName(image, vtableSymbol, vtableRva, slotCount)) {
        Logger::Error("ResolveByVTable: no vtable for symbol=%s (not found / not vtable / not corrected)",
            vtableSymbol);
        return nullptr;
    }
    if (index >= slotCount) {
        Logger::Log("ResolveByVTable: index %u out of range for vtable=%s (slotCount=%u)",
            static_cast<unsigned>(index), vtableSymbol, static_cast<unsigned>(slotCount));
        return nullptr;
    }
    void* vtable = ImageAddress::ResolveByRva(image, vtableRva);
    if (!vtable) {
        Logger::Error("ResolveByVTable: vtable address resolve failed symbol=%s rva=0x%X",
            vtableSymbol, static_cast<unsigned>(vtableRva));
        return nullptr;
    }
    // 读 [vtable + index*8] 的槽函数指针（SEH 兜底防坏地址）
    void* slotFunc = ReadVTableSlotSafe(vtable, index);
    if (!slotFunc) {
        Logger::Log("ResolveByVTable: slot read fault vtable=%s index=%u",
            vtableSymbol, static_cast<unsigned>(index));
    }
    return slotFunc;
}

// ---------------- 符号库状态查询（GetSymbolDbState / GetSymbolDbMatchRatio） ----------------
// 纯查询：不取插件生命周期锁，也不碰插件表——状态来自 SymbolMatch 自己的快照锁。
// image 是标量，没有跨模块指针可解引用，因此不需要 RequirePluginOwner / 域门。
HookApiSymbolDbState GetSymbolDbStateImpl(HookImageId image) {
    switch (SymbolMatch::GetMatchState(static_cast<uint32_t>(image))) {
        case SymbolMatch::MatchState::NoContext:   return kHookApiDbNoContext;
        case SymbolMatch::MatchState::NotBuilt:    return kHookApiDbNotReady;
        case SymbolMatch::MatchState::BuildFailed: return kHookApiDbBuildFailed;
        case SymbolMatch::MatchState::Identical:   return kHookApiDbIdentical;
        case SymbolMatch::MatchState::CrossVersion:return kHookApiDbCrossVersion;
        default:                                  return kHookApiDbNoContext;
    }
}

double GetSymbolDbMatchRatioImpl(HookImageId image) {
    return SymbolMatch::GetMatchRatio(static_cast<uint32_t>(image));
}

// exe 版本锚（SizeOfImage + FileHeader.TimeDateStamp）：无符号库时判断"能否直接信任原始 RVA"。
// 由 tools/container.py aob 的同一份逆向数据得出；游戏更新后这里会失配 -> 只走 AOB 兜底。
//
// SizeOfImage 必须用【去 DRM 视图】（SymbolMatch::NormalizedSizeOfImage）：下面的常量取自
// 去 DRM 的 sidecar 数据，而 DRM 剥离只删末尾 .bind 段、TimeDateStamp 与 .pdata 逐字节不变。
// 实测同一构建的两版 exe：修改版 DX11 0x36D1000 / 原版 0x3704000，TDS 都是 0x667C6FC6 ——
// 直接比原始值会让跑原版 exe 的用户恒定失配，RVA 快路径失效。
namespace {
constexpr uint32_t kAnchorDx11SizeOfImage = 0x36D2000;
constexpr uint32_t kAnchorDx11TimeDate   = 0x6AF3BD12;
constexpr uint32_t kAnchorDx12SizeOfImage = 0xFE23000;
constexpr uint32_t kAnchorDx12TimeDate   = 0x6AF3D91D;
}

// 只被 ResolveExeTarget 使用，故保持 static（随本文件一起，不再跨 TU）。
static bool ExeMatchesAnchor(HookImageId image) {
    HookImageInfo info{ sizeof(HookImageInfo) };
    if (!ImageAddress::GetInfo(image, &info) || !info.base || !info.imageSize) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(info.base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(
        reinterpret_cast<const uint8_t*>(info.base) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const uint32_t sizeOfImage = SymbolMatch::NormalizedSizeOfImage(nt);
    const uint32_t timeDate = nt->FileHeader.TimeDateStamp;
    if (image == kHookImageExeDx11) {
        return sizeOfImage == kAnchorDx11SizeOfImage && timeDate == kAnchorDx11TimeDate;
    }
    if (image == kHookImageExeDx12) {
        return sizeOfImage == kAnchorDx12SizeOfImage && timeDate == kAnchorDx12TimeDate;
    }
    return false;
}

// 只给 Loader 内部使用的"无锁取址表"：解析类入口指向不加插件锁的 Core，其余字段保持
// nullptr —— 这张表【绝不交给插件】。这样 common/HookAPI.h 里的 inline 取址工具
// （HookCurrentExeImage / ResolveByHookInfo / ResolveDataByAob）
// 可以直接复用，既不经过插件表、也不加插件生命周期锁。
// 这些 inline 工具实际只用到下面这五个入口。
// 契约：只读。返回非 const 指针只是为了配合 header 里 HookAPI* 的签名。
//
// 保持 static（只被本 TU 调用：ResolveDataByAobCore / ResolveExeTarget）。
// 命名空间内的 static 函数仍可用限定名在本 TU 内引用（AddressResolve::InternalToolApi）。
static HookAPI* InternalToolApi() {
    static const HookAPI api = [] {
        HookAPI t{};
        t.apiVersion = CIV6_HOOK_API_VERSION;
        t.structSize = static_cast<uint32_t>(sizeof(HookAPI));
        t.GetImageInfo = &ImageAddress::GetInfo;
        t.ResolveByRva = &ResolveByRvaCore;
        t.ResolveByName = &ResolveByNameCore;
        t.ResolveByPattern = &ResolveByPatternCore;
        t.ResolveByVTable = &ResolveByVTableCore;
        return t;
    }();
    return const_cast<HookAPI*>(&api);
}



// ================= 插件侧入口（阶段 6 从母体归位） =================
// 先过 PluginDomain 的归属/域门，再调上面的 *Core。

// ==== ResolveByRvaImpl ====
// 插件入口：参数全是标量（没有需要锁外抄写的插件内存），只需加锁。
void* ResolveByRvaImpl(HookImageId image, uintptr_t rva) {
    // 地址开放性门：调用方类别 × 解析目标映像域（本入口没有 loader 内部调用者，内部走 *Core）。
    auto caller = PluginDomain::RequirePluginOwner(_ReturnAddress(), "ResolveByRva");
    if (!caller || !PluginDomain::IsImageOpenToCaller(caller->category, image, "ResolveByRva")) return nullptr;
    lock_guard<std::recursive_mutex> lock(LoaderCore::LifecycleMutex());
    PluginBoundary::LoaderLockScope pbLockScope;
    // 插件侧是"矫正型"解析：没有该映像的符号上下文时，传进来的旧 RVA 已经不可信，
    // 直接解析成 base + rva 会返回一个看似合法、实则可能是另一个函数的地址，并把
    // ResolveByHookInfo 的 AOB 兜底一起吞掉。所以这里 fail-closed 返回 nullptr，
    // 与 docs/ARCHITECTURE.md §1.4 的约定一致。确实要"已按新映像坐标算好的原始 RVA"
    // 的调用方走 ResolveByRvaEx（kSectionImage），那条路径不宣称做矫正。
    if (!SymbolMatch::HasContext(image)) {
        Logger::Error("ResolveByRva rejected: no symbol database for image=%u rva=0x%llX "
                    "(raw image-relative RVAs must use ResolveByRvaEx)",
            static_cast<unsigned>(image), static_cast<unsigned long long>(rva));
        return nullptr;
    }
    return AddressResolve::ResolveByRvaCore(image, rva);
}

// ==== ResolveByNameImpl ====
void* ResolveByNameImpl(HookImageId image, const char* name) {
    // 地址开放性门（RequirePluginOwner 只做模块归属查询，不解引用插件指针）。
    auto caller = PluginDomain::RequirePluginOwner(_ReturnAddress(), "ResolveByName");
    if (!caller || !PluginDomain::IsImageOpenToCaller(caller->category, image, "ResolveByName")) return nullptr;
    if (!name || !*name) return nullptr;

    // name 是插件内存：锁外先抄进 Loader 自有 string，锁内只碰副本
    // （SymbolMatch 查表与日志都读它）。坏指针在这里失败，此时没有任何锁被持有。
    std::string nameCopy;
    if (!PluginBoundary::CopyCString(name, nameCopy) || nameCopy.empty()) {
        Logger::Error("ResolveByName rejected: name pointer unreadable");
        return nullptr;
    }

    lock_guard<std::recursive_mutex> lock(LoaderCore::LifecycleMutex());
    PluginBoundary::LoaderLockScope pbLockScope;
    return AddressResolve::ResolveByNameCore(image, nameCopy.c_str());
}

// ==== ResolveByRvaExImpl ====
void* ResolveByRvaExImpl(HookImageId image, uintptr_t rva, HookImageSection section) {
    // 地址开放性门：调用方类别 × 解析目标映像域。
    auto caller = PluginDomain::RequirePluginOwner(_ReturnAddress(), "ResolveByRvaEx");
    if (!caller || !PluginDomain::IsImageOpenToCaller(caller->category, image, "ResolveByRvaEx")) return nullptr;
    lock_guard<std::recursive_mutex> lock(LoaderCore::LifecycleMutex());
    if (section == kSectionImage) {
        // 不修正：镜像相对 RVA 直接解析（供已按新映像坐标算好的调用方使用）。
        return ImageAddress::ResolveByRva(image, rva);
    }
    const char* sectionName = nullptr;
    switch (section) {
        case kSectionText:  sectionName = ".text";  break;
        case kSectionIdata: sectionName = ".idata"; break;
        case kSectionRdata: sectionName = ".rdata"; break;
        case kSectionData:  sectionName = ".data";  break;
        default: break;
    }
    if (!sectionName) {
        Logger::Error("ResolveByRvaEx: unknown section=%d image=%u rva=0x%llX",
            static_cast<int>(section), static_cast<unsigned>(image),
            static_cast<unsigned long long>(rva));
        return nullptr;
    }
    uintptr_t sectionRva = 0;
    size_t sectionSize = 0;
    if (!AddressResolve::ResolveSectionRva(image, sectionName, &sectionRva, &sectionSize)) {
        Logger::Error("ResolveByRvaEx: section %s not found image=%u",
            sectionName, static_cast<unsigned>(image));
        return nullptr;
    }
    // 段内越界必须在这里挡掉：ImageAddress::ResolveByRva 只校验整个映像，管不到
    // "这个 RVA 是否真的落在该 section 内"。单个地址只需要 rva < sectionSize；
    // 原先的 span 参数已删除——它只对"要用连续 N 字节"的调用方有意义，而那种场景
    // 由 Patch 的 IsRangeOpenToCaller 在真实地址空间里校验，这里重复且容易误用。
    if (rva >= sectionSize) {
        Logger::Log("ResolveByRvaEx: out of section %s image=%u rva=0x%llX size=%zu",
            sectionName, static_cast<unsigned>(image),
            static_cast<unsigned long long>(rva), sectionSize);
        return nullptr;
    }
    if (sectionRva > (std::numeric_limits<uintptr_t>::max)() - rva) {
        Logger::Log("ResolveByRvaEx: section base overflow %s image=%u base=0x%llX rva=0x%llX",
            sectionName, static_cast<unsigned>(image),
            static_cast<unsigned long long>(sectionRva),
            static_cast<unsigned long long>(rva));
        return nullptr;
    }
    return ImageAddress::ResolveByRva(image, sectionRva + rva);
}

// ==== ResolveByPatternImpl ====
void* ResolveByPatternImpl(HookImageId image, const char* patternIn, HookImageSection section,
    uint32_t index) {
    // 地址开放性门（RequirePluginOwner 只做模块归属查询，不解引用插件指针）。
    auto caller = PluginDomain::RequirePluginOwner(_ReturnAddress(), "ResolveByPattern");
    if (!caller || !PluginDomain::IsImageOpenToCaller(caller->category, image, "ResolveByPattern")) return nullptr;
    if (!patternIn || !*patternIn) {
        Logger::Log("ResolveByPattern: empty pattern");
        return nullptr;
    }
    // pattern 是插件内存：锁外抄写（原实现在锁内逐字节遍历它，一个没有结尾符的指针
    // 会一路读到出错 -> lock_guard 不析构 -> 锁永久泄漏），锁内只碰副本。
    std::string patternCopy;
    if (!PluginBoundary::CopyCString(patternIn, patternCopy) || patternCopy.empty()) {
        Logger::Error("ResolveByPattern rejected: pattern pointer unreadable");
        return nullptr;
    }
    lock_guard<std::recursive_mutex> lock(LoaderCore::LifecycleMutex());
    PluginBoundary::LoaderLockScope pbLockScope;
    return AddressResolve::ResolveByPatternCore(image, patternCopy.c_str(), section, index);
}

// ==== ResolveByVTableImpl ====
void* ResolveByVTableImpl(HookImageId image, const char* vtableSymbolIn, uint32_t index) {
    // 地址开放性门（RequirePluginOwner 只做模块归属查询，不解引用插件指针）。
    auto caller = PluginDomain::RequirePluginOwner(_ReturnAddress(), "ResolveByVTable");
    if (!caller || !PluginDomain::IsImageOpenToCaller(caller->category, image, "ResolveByVTable")) return nullptr;
    if (!vtableSymbolIn || !*vtableSymbolIn) {
        Logger::Error("ResolveByVTable rejected: empty vtable symbol");
        return nullptr;
    }
    // vtableSymbol 是插件内存：锁外抄写（锁内会被 SymbolMatch 查表与日志反复读取）。
    std::string symbolCopy;
    if (!PluginBoundary::CopyCString(vtableSymbolIn, symbolCopy) || symbolCopy.empty()) {
        Logger::Error("ResolveByVTable rejected: symbol pointer unreadable");
        return nullptr;
    }
    lock_guard<std::recursive_mutex> lock(LoaderCore::LifecycleMutex());
    PluginBoundary::LoaderLockScope pbLockScope;
    return AddressResolve::ResolveByVTableCore(image, symbolCopy.c_str(), index);
}

// ============================================================================
// 嵌套消歧：候选集逐级过滤（不是互斥回退）
//   主 AOB 收集全部候选 -> 唯一命中直接通过
//   -> 主 AOB 收集候选；vices / strings 逐级过滤（AND），留空跳过
//   -> 有 vices 就要求候选满足【全部】vice 约束
//   -> 有 strings 就要求候选引用【全部】期望字符串
//   任一判据留空则跳过；过滤后取首个（理想应只剩 1 个）。
// ============================================================================

}  // namespace AddressResolve

// ---------------- LoaderCore 入口（声明在 LoaderCore.h） ----------------
// 这三个是 Loader 自身用的入口，母体与其他 TU 都按 LoaderCore:: 调用。

// 当前进程 exe 的映像 id：与 common/HookAPI.h 的 HookCurrentExeImage 同语义
// （GetImageInfo 是否有效），但直连 ImageAddress，不经过插件表/插件锁。
HookImageId LoaderCore::CurrentExeImage() {
    if (ImageAddress::IsLoaded(kHookImageExeDx11)) return kHookImageExeDx11;
    if (ImageAddress::IsLoaded(kHookImageExeDx12)) return kHookImageExeDx12;
    return kHookImageInvalid;
}

// Loader 内部解 exe 全局数据槽：算法与 common/HookAPI.h 的 ResolveDataByAob 完全相同，
// 只是走无锁内部表。供 LoaderHooks / UiInject 使用。
void* LoaderCore::ResolveDataByAobCore(HookImageId image, const char* aob, uint32_t index) {
    return ResolveDataByAob(AddressResolve::InternalToolApi(), image, aob, index);
}

void* LoaderCore::ResolveExeTarget(const HookInfoExe& info, size_t span) {
    // 走内部无锁表：游戏线程在 LoadDLL detour 里解析自家 hook 目标，不拿插件生命周期锁。
    const HookImageId image = CurrentExeImage();
    if (image == kHookImageInvalid) return nullptr;
    const HookInfo& entry = (image == kHookImageExeDx12) ? info.dx12 : info.dx11;
    if (!SymbolMatch::HasContext(image) && !AddressResolve::ExeMatchesAnchor(image)) {
        Logger::Error("ResolveExeTarget: [WARN] image=%u no symbol DB and PE identity != anchor",
            static_cast<unsigned>(image));
        return nullptr;
    }
    // 只有一条路：Rva / VTable / Name，经 pdata 矫正。
    // AOB / vices / strings 的消歧已经内化到 SymbolMatch 的匹配阶段，这里不再做。
    if (void* p = ResolveByHookInfo(AddressResolve::InternalToolApi(), image, entry)) return p;
    Logger::Log("ResolveExeTarget: image=%u kind=%d unresolved (rva=0x%llX)",
        static_cast<unsigned>(image), static_cast<int>(entry.kind),
        static_cast<unsigned long long>(entry.kind == kHookInfoRva ? entry.u.rva : 0));
    return nullptr;
}
