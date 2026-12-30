// SymbolMatch.cpp — pdata 匹配 RVA 矫正
//
// 游戏更新后 GameCore_XP2 的 RVA 变化：通过 PE 异常目录（.pdata）对函数做跨版本匹配，
// 把 old RVA（sidecar 签名表）矫正为 new RVA（当前加载的 GameCore 映像）。
//
// sidecar 二进制格式（Civ6DllLoader.symdb.bin，小端，pack(1)）——只有一种：多模块扁平容器。
//
// 多模块扁平容器（唯一格式；单模块符号库也是它，moduleCount=1）：
//   Header(32B)  : "C6SD" + version=1 + moduleCount + moduleTableOffset/moduleTableSize
//                  + dataOffset + flags + reserved
//   ModuleDesc   : 64B/模块 = imageId(1=ExeDx11,2=ExeDx12,5=GameCoreXP2)
//                  + baseSizeOfImage + baseTimeDateStamp
//                  + pdataOffset/pdataCount + symbolOffset/symbolCount
//                  + vtableOffset/vtableSlotCount + heapOffset/heapSize
//                  + aobOffset/aobSize + reserved[3]（offset 均为文件绝对偏移）
//   数据块        : 各模块 5 段依次排列（8B 对齐）：pdata / 符号 / vtable 槽位 / 字符串堆 / AOB
//
// 通用表结构：
//   pdata 签名表  : 16B/条 = begin_rva + size + unwind_hash（按 begin_rva 递增）
//   符号表        : 32B/条 = demangledNameOffset + mangledNameOffset + old_rva
//                  + kind(0=Function,1=vtable) + vtableSlotCount(u16) + reserved(u8)
//                  + normHeadHash + reserved2 + reserved3（nameOffset 相对堆）
//   vtable 槽位表 : 8B/条 = slotOffset + slotOldRva（按 vtable 符号出现顺序连续）
//   字符串堆      : NUL 结尾 UTF-8 名字连续存放
//   AOB 表        : 每条 Function = bodySize(u32) + body[n] + mask[n]（变长，n<=64）
//
// 压缩信封（Civ6DllLoader.symdb.bin.xp，RCDATA 102；只有侧载文件/资源用，裸 bin 不需要）：
//   "C6XC" + u32 algo(=1, LZMA1) + u32 original_size + payload（13B .lzma 头 + LZMA1 流）
//   未压缩 = 直接以 "C6SD" 开头（旁路文件 Civ6DllLoader.symdb.bin 的原样）
//
// 流程：Init（加载/解析 sidecar）→ BuildNewTable（身份判定 → 恒等 或 全表对齐 + 缓存）
//   → CorrectRva / CorrectByName（查询 old->new 映射）。
// BuildNewTable 身份判定顺序（与 sidecar 头记录比对）：
//   1) 去 DRM SizeOfImage（NormalizedSizeOfImage，剥末尾 .bind）+ FileHeader.TimeDateStamp
//      一致 = 同一构建 → 恒等映射，不再比较 pdata；
//   2) 头身份不同 → 逐条比较 pdata 表，一致（纯重建、函数边界未变）→ 同样恒等映射；
//   3) 两者都不同 → 启动跨版本匹配（缓存 / 全表对齐 / 叶子 AOB / vtable）。
// 对齐 = 窗口哈希锚点（唯一候选）+ LIS 锚点链（old 递增且 new 递增）
//   + 锚点间线性插值（插值处签名全等才接受）+ 首锚点之前/末锚点之后外推（同规则）
//   + 头哈希校验（有 normHeadHash 的 Function）
//   + 头 hash 局部恢复 + 函数体 AOB 恢复（两条低置信度兜底路径）。
// 这四条产出路径的不变量见 ValidateCachedMap 上方那段（校验缓存时逐条核对）。

#include "pch.h"

#include "SymbolMatch.h"
#include "NormHash.h"
#include "MatchSplash.h"
#include "../common/Logger.h"
#include "../third-party/lzma/LzmaDec.h"
#include "../third-party/hde/hde64.h"

#include <tlhelp32.h>

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <iterator>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace SymbolMatch {

// ---- "去 DRM 视图"的 SizeOfImage（导出，见 SymbolMatch.h）----
//
// DRM 剥离会删掉 exe 末尾的 .bind 段（SecVR 遗留段），SizeOfImage 随之变小，而
// TimeDateStamp 与 .pdata 表逐字节不变。sidecar 的 baseSizeOfImage 记的是"去 DRM 视图"，
// 故身份判定前先把末节连续的 DRM 段剥掉再比。
//
// 注意两个 SizeOfImage 的用途不同，不能混用：
//   - 真实 SizeOfImage（nt->OptionalHeader.SizeOfImage）：所有越界/边界检查的基准，
//     必须用镜像实际的值，否则会拿 sidecar 里的历史值去约束当前映像。
//   - NormalizedSizeOfImage：只用于【构建身份判定】（本文件的 headerIdentity，以及
//     Civ6DLLHookLoaderAPI.cpp 的 exe 版本锚 ExeMatchesAnchor）。
namespace {

inline DWORD RuntimeFunctionUnwindRva(const RUNTIME_FUNCTION& rf) {
#if defined(_MSC_VER)
    return rf.UnwindInfoAddress;
#else
    return rf.UnwindData;
#endif
}

// 只认 .bind。它的语义明确、位置固定（末节），不会误伤 GameCore 末尾的 .reloc；
// 不用"末节且非代码段"之类的启发式，那是会误伤的。
constexpr char kDrmSectionName[] = ".bind";
constexpr size_t kDrmSectionNameLen = sizeof(kDrmSectionName) - 1;

bool IsDrmSection(const IMAGE_SECTION_HEADER& section) {
    return std::memcmp(section.Name, kDrmSectionName, kDrmSectionNameLen) == 0;
}

}  // namespace

// 剥掉末节连续的 DRM 段后重算 SizeOfImage；无 DRM 段、或算出的值不合理时返回原值。
uint32_t NormalizedSizeOfImage(const IMAGE_NT_HEADERS* nt) {
    const uint32_t original = nt->OptionalHeader.SizeOfImage;
    const uint32_t alignment = nt->OptionalHeader.SectionAlignment;
    if (alignment == 0) return original;
    const IMAGE_SECTION_HEADER* const first = IMAGE_FIRST_SECTION(nt);
    const size_t count = nt->FileHeader.NumberOfSections;
    if (count == 0) return original;

    const IMAGE_SECTION_HEADER* keep = first + count - 1;
    if (!IsDrmSection(*keep)) return original;          // 末节不是 DRM 段（GameCore 即如此）
    while (keep > first && IsDrmSection(*keep)) --keep; // 跳过末节连续的 DRM 段
    // 循环停在 keep == first 时，"只剩首段"与"全是 DRM 段"两种情形都成立，必须看 *keep
    // 是不是 DRM 段才能区分：*first 仍是 DRM 才叫"全是 DRM 段"（布局异常，不采用）；
    // 否则首段是正常段（如 .text），按它重算是对的。
    if (IsDrmSection(*keep)) return original;

    const uint32_t virtualSize = keep->Misc.VirtualSize;
    const uint32_t end = keep->VirtualAddress +
        (virtualSize > keep->SizeOfRawData ? virtualSize : keep->SizeOfRawData);
    const uint64_t aligned = (static_cast<uint64_t>(end) + alignment - 1) / alignment * alignment;
    // 剥离后不应变大；变大说明节表解析有问题，退回原值而不是拿一个错的去比身份。
    if (aligned >= original) return original;
    return static_cast<uint32_t>(aligned);
}

namespace {

// ---- sidecar（Civ6DllLoader.symdb.bin）----

constexpr char kSidecarMagic[4] = { 'C', '6', 'S', 'D' };
constexpr uint32_t kSidecarVersion = 4;      // 3: AOB 条目在 packed 之后多了 u16 windowOffset      // 唯一版本：多模块扁平容器（单模块符号库 = moduleCount 1）
constexpr uint32_t kSidecarResourceId = 102;  // RCDATA 资源 id（旧资源 101 已随旧符号库退役，勿复用）
constexpr wchar_t kSidecarFileName[] = L"Civ6DllLoader.symdb.bin";

// ---- 压缩信封（RCDATA 102 / 旁路 .xp；裸 bin 以 "C6SD" 开头，不走这里）----
//
// 信封: "C6XC" + u32 algo + u32 originalSize + payload
//   algo 1 = LZMA1（唯一算法；LzmaDec，third-party/lzma；payload = .lzma 头 13B + LZMA1 流）
constexpr char kCompressedMagic[4] = { 'C', '6', 'X', 'C' };
constexpr uint32_t kCompressAlgoLzma = 1;         // LZMA1（自带解码器）
constexpr size_t kLzmaHeaderSize = 13;            // .lzma: 5B props(lc/lp/pb + dictSize) + 8B 原始大小

constexpr uint32_t kMaxPdataCount = 4'000'000;
constexpr uint32_t kMaxSymbolCount = 4'000'000;
constexpr uint64_t kMaxHeapBytes = 256ull * 1024 * 1024;
constexpr uint32_t kMaxVtableSlots = 4'000'000;
constexpr uint32_t kUnmatched = UINT32_MAX;
// "没有头 hash"的标记：符号表的 normHeadHash 字段 0 = 无。
// 生成端（tools/container.py 的 run_normhash：nhh 初值全 0，无头哈希或 SizeOfProlog<=0 时保持 0）
// 统一写 0；Fnv1a64 至少哈希 1 个字节，取不到初值。
// 早期版本的符号库曾用 FNV-1a64 初值当占位，那批文件已随 sidecar 重新生成而不复存在
// （39,542 条占位值现均为 0），故运行时不再容忍该值——容忍它反而会让这些条目进入
// 头 hash 校验，在 SymbolMatch.cpp 的 mapping[oi] = kUnmatched 处抹掉正确锚点。
// 单条函数体 AOB 的字节数上限（生成端 tools/container.py 的 MAX_AOB 硬约束）。运行时用它做
// "符号表与 AOB 块是否同步"的自洽探测：失步时读到的多半是函数体字节，值会越界。
constexpr uint32_t kMaxAobBytes = 64;
constexpr uint32_t kMaxStrings = 1'000'000;   // 容器字符串池上限（防御异常容器）

// ---- 磁盘缓存（exe 目录 Civ6DllLoader\pdata_cache.bin）----

constexpr char kCacheMagic[4] = { 'C', '6', 'P', 'C' };
// v2：缓存自校验改为"有头 hash 就必须核头 hash"，不再用尺寸+unwind 相等代替。版本号
// 变化会让旧的 cache 文件整体失效（LoadCache 见版本不符直接丢弃），这是刻意的。
// v3：缓存头加 imageTimestamp + flags，且**只保存走完全量管线后的最终映射**
// （v2 在 AlignTables 之后就写，存的是没有段内插值的中间态，命中时少一整档条目）。
constexpr uint32_t kCacheVersion = 4;
constexpr uint32_t kCacheFlagComplete = 1u;   // 走完全量管线，映射是最终态
constexpr wchar_t kCacheDirName[] = L"Civ6DllLoader";
constexpr wchar_t kCacheFileName[] = L"pdata_cache.bin";

#pragma pack(push, 1)
struct ContainerHeader {         // 32 字节
    char magic[4];
    uint32_t version;            // kSidecarVersion
    uint32_t moduleCount;
    uint32_t moduleTableOffset;
    uint32_t moduleTableSize;
    uint32_t dataOffset;
    uint32_t flags;
    uint32_t reserved;
};
struct ModuleDesc {              // 64 字节/模块
    uint32_t imageId;            // 1=ExeDx11, 2=ExeDx12, 5=GameCoreXP2
    uint32_t baseSizeOfImage;
    uint32_t baseTimeDateStamp;  // 源 PE FileHeader.TimeDateStamp
    uint32_t pdataOffset;        // 以下 offset 均为文件绝对偏移
    uint32_t pdataCount;
    uint32_t symbolOffset;
    uint32_t symbolCount;
    uint32_t vtableOffset;
    uint32_t vtableSlotCount;
    uint32_t heapOffset;
    uint32_t heapSize;
    uint32_t aobOffset;
    uint32_t aobSize;
    uint32_t stringTableOffset;  // 原 reserved[0]：字符串池起点（文件绝对偏移）
    uint32_t stringCount;        // 原 reserved[1]：字符串条数（0 = 无字符串段）
    uint32_t strRefOffset;       // 原 reserved[2]：每符号 strRefs 起点（按符号顺序）
};
struct PdataSig {                // pdata 签名表条目（sidecar 里 16 字节；运行时 new 表 20 字节）
    uint32_t begin_rva;
    uint32_t size;
    uint64_t unwind_hash;
    uint32_t prologSize;          // SizeOfProlog（UNWIND_INFO offset 1）；sidecar 的 pdata 表无此字段，恒 0
};
struct SymbolEntry {             // 符号表条目，32 字节
    uint32_t demangledNameOffset;  // 相对堆，0 = 无
    uint32_t mangledNameOffset;    // 相对堆，0 = 无
    uint32_t old_rva;
    uint8_t kind;                  // 0=Function，1=vtable
    uint16_t vtableSlotCount;      // vtable 槽位数（16 位；pack(1) 占 +13..+14）
    uint8_t reserved;              // 保留（0）
    uint64_t normHeadHash;
    uint32_t reserved2;
    uint32_t reserved3;
};
struct VtableSlot {              // vtable 槽位，8 字节
    uint32_t slotOffset;
    uint32_t slotOldRva;
};
struct CacheLeaf {               // 叶子映射条目（v4），9 字节
    uint32_t oldRva;
    uint32_t newRva;
    uint8_t conf;                // g_leafConf：1=强(字符串/头哈希) 2=中(AOB/vtable)
};
struct CacheHeader {             // pdata_cache.bin 头，40 字节
    char magic[4];
    uint32_t version;
    uint64_t fingerprint;        // new pdata 指纹
    uint64_t oldFingerprint;     // old pdata 指纹（sidecar 内容）
    uint32_t entryCount;
    // v3 追加：缓存只对"这一个映像的这一版"有效。pdata 指纹覆盖整张表，构建时间戳
    // 覆盖"同表不同构建"（例如只改代码不改 pdata 的补丁），两者任一变化都要求重建。
    uint32_t imageTimestamp;     // 映像 PE FileHeader.TimeDateStamp
    uint32_t flags;              // bit0 = kCacheFlagComplete
    // v4：把"管线跑完之后的完整状态"一起存，命中即完全跳过匹配。
    // v3 只存 pdata 的 mapping，命中后还得把叶子 AOB / 传播 / vice / 收口重跑一遍，
    // 结果既慢又不一致（g_lastConf 为空会让 vice check 把强证据也撤掉）。
    uint32_t leafCount;          // 叶子映射条数（leafMap）
};
#pragma pack(pop)

static_assert(sizeof(ContainerHeader) == 32, "ContainerHeader must be 32 bytes");
static_assert(sizeof(ModuleDesc) == 64, "ModuleDesc must be 64 bytes");
static_assert(sizeof(PdataSig) == 20, "PdataSig must be 20 bytes");
static_assert(sizeof(SymbolEntry) == 32, "SymbolEntry must be 32 bytes");
static_assert(sizeof(VtableSlot) == 8, "VtableSlot must be 8 bytes");
static_assert(sizeof(CacheLeaf) == 9, "CacheLeaf must be 9 bytes");
static_assert(sizeof(CacheHeader) == 40, "CacheHeader must be 40 bytes");
static_assert(sizeof(RUNTIME_FUNCTION) == 12, "RUNTIME_FUNCTION must be 12 bytes on x64");

// 符号表运行时形态（紧凑扁平：名字/字符串引用/vtable槽位均存于上下文连续 arena，避免 20 万+ 次小堆分配）
struct Symbol {
    uint32_t demangledOff = 0;       // nameArena 偏移（0 = 空串）
    uint32_t mangledOff = 0;         // nameArena 偏移（0 = 空串）
    uint32_t old_rva = 0;
    uint32_t strRefOff = 0;          // strRefData 起始下标
    uint32_t strRefCount = 0;        // 该函数引用的字符串条数
    uint32_t slotOff = 0;            // vtableSlots 起始下标
    uint16_t slotCount = 0;          // kind==1 时的槽位数
    uint8_t kind = 0;                // 0=Function，1=vtable
};
static_assert(sizeof(Symbol) == 28, "Symbol must be 28 bytes");

inline const char* ArenaCStr(const std::vector<char>& arena, uint32_t off) {
    return (off != 0 && off < arena.size()) ? (arena.data() + off) : "";
}

// ---- 状态（CorrectRva/CorrectByName 在游戏线程被调，Init/BuildNewTable 在加载线程，
//      用互斥锁保护共享表）----

std::mutex g_mutex;

// 构建期串行化锁（Init 与 BuildNewTable 互斥）。
// 为什么必须串行：构建过程会把该映像的 old pdata / 符号表 / AOB 表从 ContextState【move 到】
// 进程级 globals（见 BuildNewTable），构建结束再由 RestoreContextFromGlobals 搬回；两次构建
// 并发就会互相搬错模块的数据。只罩"解析 + 构建"这条冷路径：CorrectRva / CorrectByName /
// CorrectVTableByName 仍只用 g_mutex，构建期间对应上下文已置 tableReady=false，
// 因此游戏线程的查询不会被这把锁挡住。
std::mutex g_buildMutex;

// 前置声明（定义在 ParseNewPdata 之前）
uint64_t ComputeTableFingerprint(const std::vector<PdataSig>& table);

std::vector<PdataSig> g_oldPdata;                 // old 签名表（按 begin_rva 升序）
std::vector<Symbol> g_symbols;                    // 符号表
std::vector<VtableSlot> g_vtableSlots;            // vtable 槽位连续 arena
std::vector<char> g_nameArena;                    // 符号名字连续 arena（index 0 为 '\0'）
std::vector<char> g_stringArena;                  // 字符串池连续 arena
std::vector<uint32_t> g_stringOffsets;            // 每条字符串在 stringArena 的起始偏移
std::vector<uint32_t> g_strRefData;               // 所有符号 strRefs 扁平表
std::vector<uint32_t> g_viceData;                  // vice 扁平表：每 2 个 = callIndex, calleeFuncIndex
std::vector<uint32_t> g_aobOrder;                 // AOB 段顺序 -> old_rva
// 零拷贝符号名索引：只存 64 位 FNV-1a 哈希 + symbols[] 下标，查询时二分哈希再 strcmp nameArena，
// 相比 std::unordered_map<std::string, size_t> 避免重复拷贝 10 万+ 条字符串和堆节点。
struct NameIndexEntry {
    uint64_t hash;
    uint32_t symIdx;
};
using NameIndex = std::vector<NameIndexEntry>;

inline uint64_t HashNameFnv1a(const char* s) {
    uint64_t h = 14695981039346656037ull;
    while (*s) {
        h ^= static_cast<unsigned char>(*s++);
        h *= 1099511628211ull;
    }
    return h;
}

inline size_t FindInNameIndex(const NameIndex& idx, const std::vector<Symbol>& symbols,
    const std::vector<char>& nameArena, bool mangled, const char* name) {
    if (idx.empty() || !name || !*name) return SIZE_MAX;
    const uint64_t h = HashNameFnv1a(name);
    auto it = std::lower_bound(idx.begin(), idx.end(), h,
        [](const NameIndexEntry& e, uint64_t val) { return e.hash < val; });
    while (it != idx.end() && it->hash == h) {
        const Symbol& sym = symbols[it->symIdx];
        const uint32_t off = mangled ? sym.mangledOff : sym.demangledOff;
        if (std::strcmp(ArenaCStr(nameArena, off), name) == 0) return it->symIdx;
        ++it;
    }
    return SIZE_MAX;
}

NameIndex g_byDemangled;
NameIndex g_byMangled;
std::unordered_map<uint32_t, uint64_t> g_headHashByRva;  // old_rva -> normHeadHash（Function 且有值）
struct AobInfo {                // 函数体 AOB 条目信息
    uint32_t bodySize = 0;
    size_t dataOffset = 0;      // 在 g_aobData 里的偏移（body 起始，mask 紧随其后）
    uint8_t uniqLen = 0;        // 生成端算出的"最短唯一前缀"长度（0=未算出，验证时回退）
    uint32_t viceOffset = 0;    // 在 g_viceData 里的偏移（每对 = callIndex, calleeFuncIndex）
    uint32_t viceCount = 0;
    uint16_t windowOffset = 0;  // AOB 窗口相对函数起点的偏移（0 = 就在函数头）
    uint64_t fullHash = 0;      // 全函数体归一化哈希（加分项，不作否决判据）
};
struct VtableInfo {              // vtable 符号信息（跨版本定位用）
    uint32_t old_rva = 0;        // vtable 地址（.rdata）
    std::vector<VtableSlot> slots;  // 槽位表（offset + funcRva，含叶子槽函数）
};
std::vector<uint8_t> g_aobData;                    // 函数体 AOB 表原始数据
std::unordered_map<uint32_t, AobInfo> g_aobByRva;  // old_rva -> AOB 信息
uint64_t g_oldFingerprint = 0;                 // old pdata 表指纹（sidecar 内容）
uint32_t g_baseSizeOfImage = 0;
uint32_t g_baseTimeDateStamp = 0;
bool g_loaded = false;
bool g_identical = false;  // 版本一致（恒等映射）：跳过一切 pdata 匹配，RVA 恒等解析
// 头哈希归一化上下文：aobgen 的对齐规则需要函数边界与数据段下界。
// 数据段下界 = 所有非可执行节里最小的 VirtualAddress（.rdata/.data 之类）。
namespace {
struct PeNormGeo { uint32_t dataFloor = 0; uint32_t imageSize = 0; };

PeNormGeo GetPeNormGeo(const uint8_t* base, uint32_t imageSize) {
    PeNormGeo g;
    g.imageSize = imageSize;
    if (base == nullptr) return g;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return g;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return g;
    uint32_t floor = 0;
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) continue;
        if (sec[i].Misc.VirtualSize == 0) continue;
        if (floor == 0 || sec[i].VirtualAddress < floor) floor = sec[i].VirtualAddress;
    }
    g.dataFloor = floor;
    return g;
}

// 按 aobgen 口径给某个新版函数算头哈希。
uint64_t HeadHashOf(const uint8_t* base, uint32_t imageSize, const PdataSig& e, size_t headLen) {
    const PeNormGeo geo = GetPeNormGeo(base, imageSize);
    NormHash::Context ctx;
    ctx.codeRva   = e.begin_rva;
    ctx.funcBegin = e.begin_rva;
    ctx.funcEnd   = e.begin_rva + e.size;
    ctx.dataFloor = geo.dataFloor;
    ctx.imageSize = geo.imageSize;
    return NormHash::NormalizedHeadHash(base + e.begin_rva, headLen, ctx);
}
} // namespace

std::unordered_map<uint32_t, uint32_t> g_leafMap;  // 叶子符号 old_rva -> new_rva（跨版本 AOB 匹配结果）
// 叶子映射的置信度：1=强（字符串/调用关系）  2=中（AOB 扫描 / vtable 回填）
// 先写者优先（emplace 不覆盖），所以按"强在前、弱在后"的顺序跑就等于强不可纠。
std::unordered_map<uint32_t, uint8_t> g_leafConf;

std::vector<PdataSig> g_newPdata;                 // new 签名表（按 begin_rva 升序）
std::vector<uint32_t> g_map;                      // old_idx -> new_idx / kUnmatched
uintptr_t g_newBase = 0;                         // 当前构建的新映像基址（AOB 确认用）
bool g_tableReady = false;

// ---- 多模块上下文（每个 HookImageId 一份）----
struct ContextState {
    uint32_t imageId = 0;
    uint32_t baseSizeOfImage = 0;
    uint32_t baseTimeDateStamp = 0;
    std::vector<PdataSig> oldPdata;
    std::vector<Symbol> symbols;
    std::vector<VtableSlot> vtableSlots;
    std::vector<char> nameArena;        // 符号名连续 arena
    std::vector<char> stringArena;      // 字符串池连续 arena
    std::vector<uint32_t> stringOffsets;// 字符串池偏移表
    std::vector<uint32_t> strRefData;   // 所有符号 strRefs 扁平表
    std::vector<uint32_t> viceData;     // vice 扁平表（容器 AOB 条目尾部）
    std::vector<uint32_t> aobOrder;     // AOB 段第 k 条 -> old_rva（vice 的 calleeFuncIndex 解引用依据）
    NameIndex byDemangled;
    NameIndex byMangled;
    std::unordered_map<uint32_t, uint64_t> headHashByRva;
    std::vector<uint8_t> aobData;
    std::unordered_map<uint32_t, AobInfo> aobByRva;
    uint64_t oldFingerprint = 0;
    bool loaded = false;
    bool identical = false;
    std::unordered_map<uint32_t, uint32_t> leafMap;
    // 摊平后的查询表：旧 RVA -> 新 RVA。匹配阶段结束后一次性建好，
    // pdata 函数与叶子函数都在里面，查询时只做一次哈希查找。
    // AOB 字节确认在**建表时**做（剔除顺序错位导致的同签名误配），
    // 查询路径不再做任何验证，也不再区分“有没有 pdata 条目”。
    std::unordered_map<uint32_t, uint32_t> flatMap;
    std::vector<PdataSig> newPdata;
    std::vector<uint32_t> map;
    uintptr_t newBase = 0;   // 新映像基址（构建 NewTable 时记下，供 CorrectRva 做 AOB 确认）
    bool tableReady = false;
    // 是否已经为这个映像执行过建表（无论成败）。用它与 tableReady 一起区分
    // "还没轮到"（NotBuilt）与"试过但失败"（BuildFailed）—— GetMatchState 需要这个区别。
    bool buildAttempted = false;
};
static std::unordered_map<uint32_t, ContextState> g_contexts;  // imageId -> 上下文

// ---- 工具函数 ----

bool ReadWholeFile(const wchar_t* path, std::vector<uint8_t>& out) {
    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    bool ok = false;
    do {
        LARGE_INTEGER li{};
        if (!GetFileSizeEx(file, &li) || li.QuadPart <= 0 ||
            li.QuadPart > static_cast<LONGLONG>(256 * 1024 * 1024)) break;
        out.resize(static_cast<size_t>(li.QuadPart));
        DWORD read = 0;
        if (!ReadFile(file, out.data(), static_cast<DWORD>(out.size()), &read, nullptr) ||
            read != out.size()) {
            out.clear();
            break;
        }
        ok = true;
    } while (false);
    CloseHandle(file);
    return ok;
}

// LZMA1 解码（third-party/lzma）。payload = .lzma 头（5B props + 8B 原始大小）+ LZMA1 流；
// LzmaDecode 把 dest 直接当字典用（dicSize 必须 <= destLen），一次解完，无需额外窗口内存。
bool LzmaDecodeRaw(const uint8_t* payload, size_t payloadLen, uint32_t origSize,
    std::vector<uint8_t>& out) {
    if (payloadLen <= kLzmaHeaderSize) {
        Logger::Log("SymbolMatch: lzma payload too small (%zu)", payloadLen);
        return false;
    }
    // .lzma 头的 8 字节原始大小若已知（非 0xFF...）则必须与信封一致
    uint64_t declared = 0;
    for (int i = 0; i < 8; ++i) declared |= static_cast<uint64_t>(payload[5 + i]) << (8 * i);
    if (declared != UINT64_MAX && declared != origSize) {
        Logger::Error("SymbolMatch: lzma size mismatch (header=%llu envelope=%u)",
            static_cast<unsigned long long>(declared), origSize);
        return false;
    }
    const uint8_t* stream = payload + kLzmaHeaderSize;
    const SizeT streamLen = static_cast<SizeT>(payloadLen - kLzmaHeaderSize);
    if (streamLen < LZMA_REQUIRED_INPUT_MAX) {
        Logger::Log("SymbolMatch: lzma stream too small (%zu)", payloadLen - kLzmaHeaderSize);
        return false;
    }

    struct SzAllocator final : ISzAlloc {
        static void* AllocImpl(void* self, size_t size) { (void)self; return std::malloc(size); }
        static void FreeImpl(void* self, void* address) { (void)self; std::free(address); }
        SzAllocator() { Alloc = &AllocImpl; Free = &FreeImpl; }
    };
    SzAllocator alloc;

    // 在提交这块（可能很大的）输出缓冲之前先校验 .lzma 头：
    //   payload[0] = lc/lp/pb 编码，必须 < 9*5*5（与 LzmaProps_Decode 同口径）；
    //   payload[1..4] = 字典大小，0 视为无效（真实产物是 16MB）。
    // 顺序很重要：坏头不再触发大分配（大小上限与比例校验已在 DecompressSidecar 做过）。
    const uint8_t propsByte = payload[0];
    const uint32_t dictSize = static_cast<uint32_t>(payload[1]) |
        (static_cast<uint32_t>(payload[2]) << 8) |
        (static_cast<uint32_t>(payload[3]) << 16) |
        (static_cast<uint32_t>(payload[4]) << 24);
    if (propsByte >= (9 * 5 * 5) || dictSize == 0) {
        Logger::Log("SymbolMatch: bad lzma header props=0x%02X dict=%u", propsByte, dictSize);
        return false;
    }

    out.resize(origSize);
    SizeT destLen = static_cast<SizeT>(origSize);
    SizeT srcLen = streamLen;
    ELzmaStatus status = LZMA_STATUS_NOT_SPECIFIED;
    const SRes res = LzmaDecode(out.data(), &destLen, stream, &srcLen,
        payload, LZMA_PROPS_SIZE, LZMA_FINISH_END, &status, &alloc);
    if (res != SZ_OK || destLen != origSize) {
        Logger::Error("SymbolMatch: LzmaDecode failed res=%d destLen=%zu want=%u status=%d",
            static_cast<int>(res), static_cast<size_t>(destLen), origSize, static_cast<int>(status));
        out.clear();
        return false;
    }
    // LzmaDecode 会把 *srcLen 更新为实际消费字节数：必须整段用完（尾部多余 = 载荷被改过）。
    if (srcLen != streamLen) {
        Logger::Log("SymbolMatch: lzma payload trailing bytes (consumed=%zu of %zu)",
            static_cast<size_t>(srcLen), static_cast<size_t>(streamLen));
        out.clear();
        return false;
    }
    return true;
}

// 解压 sidecar（自带 LZMA1 解码器，与 tools/container.py compress 对称）：
//   "C6XC" + u32 algo(=1) + u32 originalSize + payload（13B .lzma 头 + LZMA1 流）
// 未压缩文件以 "C6SD" 开头，调用方直接透传给 ParseContainer。
bool DecompressSidecar(const std::vector<uint8_t>& packed, std::vector<uint8_t>& out) {
    if (packed.size() < 12 || std::memcmp(packed.data(), kCompressedMagic, 4) != 0) {
        Logger::Log("SymbolMatch: bad sidecar envelope (%zu bytes, no C6XC magic)", packed.size());
        return false;
    }
    uint32_t algoTag = 0;
    uint32_t origSize = 0;
    std::memcpy(&algoTag, packed.data() + 4, 4);
    std::memcpy(&origSize, packed.data() + 8, 4);
    if (algoTag != kCompressAlgoLzma) {
        Logger::Log("SymbolMatch: unknown compress algo %u", algoTag);
        return false;
    }
    if (origSize == 0 || origSize > 512u * 1024 * 1024) {
        Logger::Log("SymbolMatch: implausible envelope originalSize=%u", origSize);
        return false;  // 安全上限
    }

    const uint8_t* src = packed.data() + 12;
    const size_t srcLen = static_cast<size_t>(packed.size() - 12);
    // 信封声明的原始大小必须与压缩流长度成合理比例才接受：真实载荷约 11:1，LZMA 对极端
    // 重复数据可到数百倍，取 1024x + 64KB 已足够宽松。没有这条，一个几十字节的畸形文件
    //（旁路文件 Civ6DllLoader.symdb.bin 就在 loader 同目录、可写）就能让 LzmaDecodeRaw 里
    // 的 out.resize() 提交到 512MB。
    const uint64_t maxPlausible = static_cast<uint64_t>(srcLen) * 1024ull + (64ull * 1024);
    if (static_cast<uint64_t>(origSize) > maxPlausible) {
        Logger::Log("SymbolMatch: envelope originalSize=%u implausible for %zu-byte payload",
            origSize, srcLen);
        return false;
    }
    if (!LzmaDecodeRaw(src, srcLen, origSize, out)) return false;
    Logger::Log("SymbolMatch: sidecar decompressed algo=lzma %zu -> %u bytes", srcLen, origSize);
    return true;
}

// 只读磁盘 PE 文件前 16 KiB 头信息，计算 (rawSizeOfImage, NormalizedSizeOfImage, TimeDateStamp)。
// 用于恒等构建快路径：避免把 266.5 MB 的 CivilizationVI_DX12.exe 整文件读入内存只为比对两个 32 位整数。
static bool ReadPeIdentityFromFile(const wchar_t* path, uint32_t& outRawSize,
    uint32_t& outNormSize, uint32_t& outTimeDateStamp) {
    if (!path || !*path) return false;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    uint8_t hdr[16384];
    DWORD read = 0;
    const BOOL okRead = ReadFile(f, hdr, sizeof(hdr), &read, nullptr);
    CloseHandle(f);
    if (!okRead || read < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) return false;
    const size_t ntOff = static_cast<size_t>(dos->e_lfanew);
    if (ntOff + sizeof(IMAGE_NT_HEADERS) > read) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(hdr + ntOff);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const size_t secOff = ntOff + offsetof(IMAGE_NT_HEADERS, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader;
    const size_t secEnd = secOff + static_cast<size_t>(nt->FileHeader.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER);
    if (secEnd > read) return false;
    outRawSize = nt->OptionalHeader.SizeOfImage;
    outNormSize = NormalizedSizeOfImage(nt);
    outTimeDateStamp = nt->FileHeader.TimeDateStamp;
    return outRawSize != 0 && outTimeDateStamp != 0;
}

// 解析容器内一个模块的数据段（data = 容器字节；各段偏移为文件绝对偏移，身份已由调用方校验）
bool ParseModuleData(const uint8_t* data, size_t size, const ModuleDesc& m, const char* sourceTag,
    bool identicalFastPath = false) {
    if (!data) return false;
    const uint32_t aobOffset = m.aobOffset;
    uint32_t aobSize = identicalFastPath ? 0u : m.aobSize;
    if (m.pdataCount > kMaxPdataCount || m.symbolCount > kMaxSymbolCount ||
        m.heapSize > kMaxHeapBytes || m.vtableSlotCount > kMaxVtableSlots) {
        Logger::Log("SymbolMatch: %s unreasonable counts (pdata=%u symbols=%u heap=%u slots=%u)",
            sourceTag, m.pdataCount, m.symbolCount, m.heapSize, m.vtableSlotCount);
        return false;
    }
    const uint64_t pdataEnd = static_cast<uint64_t>(m.pdataOffset) +
        static_cast<uint64_t>(m.pdataCount) * 16;  // sidecar pdata 表固定 16 字节/条
    const uint64_t symbolEnd = static_cast<uint64_t>(m.symbolOffset) +
        static_cast<uint64_t>(m.symbolCount) * sizeof(SymbolEntry);
    const uint64_t heapEnd = static_cast<uint64_t>(m.heapOffset) + m.heapSize;
    const uint64_t slotEnd = static_cast<uint64_t>(m.vtableOffset) +
        static_cast<uint64_t>(m.vtableSlotCount) * sizeof(VtableSlot);
    const uint64_t aobEnd = static_cast<uint64_t>(aobOffset) + m.aobSize;
    if (pdataEnd > size || symbolEnd > size || heapEnd > size || slotEnd > size || aobEnd > size) {
        Logger::Log("SymbolMatch: %s module extents out of range (pdata=%llu symbols=%llu heap=%llu "
                    "slots=%llu aob=%llu size=%zu)", sourceTag, pdataEnd, symbolEnd, heapEnd,
            slotEnd, aobEnd, size);
        return false;
    }

    // pdata 签名表（恒等构建快路径下跳过，不分配 3-5 万条 PdataSig）
    std::vector<PdataSig> oldPdata;
    if (!identicalFastPath) {
        oldPdata.reserve(m.pdataCount);
        for (uint32_t i = 0; i < m.pdataCount; ++i) {
            const uint8_t* p = data + m.pdataOffset + static_cast<uint64_t>(i) * 16;
            PdataSig e{};
            std::memcpy(&e.begin_rva, p, 4);
            std::memcpy(&e.size, p + 4, 4);
            std::memcpy(&e.unwind_hash, p + 8, 8);
            e.prologSize = 0;
            oldPdata.push_back(e);
        }
        if (oldPdata.empty()) {
            Logger::Log("SymbolMatch: %s empty pdata table", sourceTag);
            return false;
        }
        std::stable_sort(oldPdata.begin(), oldPdata.end(),
            [](const PdataSig& a, const PdataSig& b) { return a.begin_rva < b.begin_rva; });
    } else if (m.pdataCount == 0) {
        Logger::Log("SymbolMatch: %s empty pdata table", sourceTag);
        return false;
    }

    // 符号表 + vtable 槽位 + 零拷贝扁平名字 arena（直接整块拷贝 heap，无 10 万+ std::string 分配）
    const uint8_t* heap = data + m.heapOffset;
    std::vector<char> nameArena;
    nameArena.resize(static_cast<size_t>(m.heapSize) + 2, '\0');
    if (m.heapSize > 0) {
        std::memcpy(nameArena.data() + 1, heap, m.heapSize);
    }
    std::vector<Symbol> symbols;
    symbols.reserve(m.symbolCount);
    std::vector<VtableSlot> vtableSlots;
    if (m.vtableSlotCount > 0) vtableSlots.reserve(m.vtableSlotCount);
    NameIndex byDemangled;
    NameIndex byMangled;
    byDemangled.reserve(m.symbolCount);
    byMangled.reserve(m.symbolCount);
    std::unordered_map<uint32_t, uint64_t> headHashByRva;
    // ---- 字符串池 + 每符号 strRefs（扁平 arena，零 std::string 堆分配；恒等快路径跳过）----
    std::vector<char> stringArena;
    std::vector<uint32_t> stringOffsets;
    std::vector<uint32_t> strRefData;
    size_t strRefCursor = 0;
    const bool haveStrings = (!identicalFastPath && m.stringTableOffset != 0 && m.stringCount != 0 &&
        m.strRefOffset > m.stringTableOffset + 4 && m.strRefOffset <= size &&
        m.stringCount <= kMaxStrings);
    if (haveStrings) {
        const size_t rawLen = static_cast<size_t>(m.strRefOffset - (m.stringTableOffset + 4));
        stringArena.resize(rawLen + 1, '\0');
        std::memcpy(stringArena.data(), data + m.stringTableOffset + 4, rawLen);
        stringOffsets.reserve(m.stringCount);
        size_t pos = 0;
        for (uint32_t i = 0; i < m.stringCount; ++i) {
            const size_t maxLen = rawLen - pos;
            const size_t len = strnlen(stringArena.data() + pos, maxLen);
            if (len >= maxLen) { stringOffsets.clear(); stringArena.clear(); break; }
            stringOffsets.push_back(static_cast<uint32_t>(pos));
            pos += len + 1;
        }
        if (stringOffsets.size() == m.stringCount) strRefCursor = m.strRefOffset;
        else { stringOffsets.clear(); stringArena.clear(); }
    }

    std::vector<uint8_t> aobData;
    std::vector<uint32_t> viceData;
    std::vector<uint32_t> aobOrder;   // AOB 段第 k 条 -> old_rva（calleeFuncIndex 的解析依据）
    std::unordered_map<uint32_t, AobInfo> aobByRva;
    size_t aobCursor = aobOffset;   // AOB 表当前偏移
    uint32_t slotCursor = 0;
    size_t vtableSymbols = 0;

    for (uint32_t i = 0; i < m.symbolCount; ++i) {
        SymbolEntry se{};
        std::memcpy(&se, data + m.symbolOffset + static_cast<uint64_t>(i) * sizeof(SymbolEntry), sizeof(se));
        Symbol sym;
        sym.old_rva = se.old_rva;
        sym.kind = se.kind;

        const auto readNameOff = [&](uint32_t off) -> uint32_t {
            if (off == 0 || off >= m.heapSize) return 0;
            const char* p = nameArena.data() + 1 + off;
            const size_t maxLen = m.heapSize - off;
            const size_t len = strnlen(p, maxLen);
            if (len == 0 || len >= maxLen) return 0;  // 空或无 NUL，视为无效
            return off + 1;
        };
        sym.demangledOff = readNameOff(se.demangledNameOffset);
        sym.mangledOff = readNameOff(se.mangledNameOffset);

        const uint32_t slotCount = se.vtableSlotCount;

        if (sym.kind == 1 && slotCount != 0) {
            // 上界以【本模块声明的槽位总数】m.vtableSlotCount 为准（它的 extent 已在上面的
            // 范围校验里证明落在文件内）。只比整文件 size 的话，槽位游标越过 vtable 块之后
            // 会继续把紧邻的名字堆 / AOB 字节当成槽位读出来。
            const uint64_t slotEndCursor = static_cast<uint64_t>(slotCursor) + slotCount;
            if (m.vtableOffset == 0 ||
                slotEndCursor > kMaxVtableSlots ||
                slotEndCursor > m.vtableSlotCount) {
                Logger::Log("SymbolMatch: %s vtable slot overflow at symbol %u "
                            "(cursor=%u count=%u declared=%u)", sourceTag, i,
                    slotCursor, slotCount, m.vtableSlotCount);
                return false;
            }
            sym.slotOff = static_cast<uint32_t>(vtableSlots.size());
            sym.slotCount = static_cast<uint16_t>(slotCount);
            for (uint32_t s = 0; s < slotCount; ++s) {
                VtableSlot vs{};
                std::memcpy(&vs, data + m.vtableOffset +
                    static_cast<uint64_t>(slotCursor + s) * sizeof(VtableSlot), sizeof(vs));
                vtableSlots.push_back(vs);
            }
            slotCursor += slotCount;
            ++vtableSymbols;
        } else if (!identicalFastPath && sym.kind == 0 && se.normHeadHash != 0 && sym.old_rva != 0) {
            headHashByRva.emplace(sym.old_rva, se.normHeadHash);
        }

        // Function 符号读函数体 AOB（bodySize + body + mask）
        if (sym.kind == 0 && aobSize != 0) {
            if (aobCursor + 4 <= static_cast<uint64_t>(aobOffset) + aobSize) {
                // 容器里 bodySize 低 24 位是长度，高 8 位是生成端算出的
                // "最短唯一前缀长度"（旧容器该位为 0，验证时回退到固定窗口）。
                uint32_t packed = 0;
                std::memcpy(&packed, data + aobCursor, 4);
                aobCursor += 4;
                const uint8_t uniqLen = static_cast<uint8_t>(packed >> 24);
                uint32_t bodySize = packed & 0x00FFFFFFu;
                uint16_t winOff = 0;
                if (aobCursor + 2 <= static_cast<uint64_t>(aobOffset) + aobSize) {
                    std::memcpy(&winOff, data + aobCursor, 2);
                    aobCursor += 2;
                }
                uint64_t fullHash = 0;
                if (aobCursor + 8 <= static_cast<uint64_t>(aobOffset) + aobSize) {
                    std::memcpy(&fullHash, data + aobCursor, 8);
                    aobCursor += 8;
                }
                const uint64_t span = static_cast<uint64_t>(bodySize) * 2;
                if (bodySize == 0 || bodySize > kMaxAobBytes) {
                    // 生成端硬性 <= kMaxAobBytes。越界说明符号表与 AOB 块已经失步：继续按顺序读
                    // 只会把函数体错配到别的 old_rva（AOB 恢复路径据此给出错误的矫正地址，
                    // 且全程无日志）。丢弃剩余 AOB，符号表本身照常解析。
                    Logger::Log("SymbolMatch: %s AOB desync at symbol %u (bodySize=%u); "
                                "remaining AOB records dropped",
                        sourceTag, i, bodySize);
                    aobSize = 0;
                } else if (aobCursor + span <= static_cast<uint64_t>(aobOffset) + aobSize) {
                    const size_t off = aobData.size();
                    aobData.insert(aobData.end(), data + aobCursor, data + aobCursor + span);
                    aobCursor += span;
                    // vice 列表：{callIndex, calleeFuncIndex}，callee 的 AOB 按索引引用 AOB 段
                    uint32_t viceOff = 0, viceCnt = 0;
                    const uint64_t aobEndAll = static_cast<uint64_t>(aobOffset) + aobSize;
                    if (aobCursor + 4 <= aobEndAll) {
                        uint32_t nVices = 0;
                        std::memcpy(&nVices, data + aobCursor, 4);
                        aobCursor += 4;
                        const uint64_t need = static_cast<uint64_t>(nVices) * 8;
                        if (aobCursor + need <= aobEndAll) {
                            viceOff = static_cast<uint32_t>(viceData.size());
                            for (uint32_t k = 0; k < nVices; ++k) {
                                uint32_t ci = 0, cidx = 0;
                                std::memcpy(&ci, data + aobCursor + k * 8, 4);
                                std::memcpy(&cidx, data + aobCursor + k * 8 + 4, 4);
                                viceData.push_back(ci);
                                viceData.push_back(cidx);
                            }
                            aobCursor += need;
                            viceCnt = nVices;
                        }
                    }
                    aobOrder.push_back(sym.old_rva);
                    aobByRva.emplace(sym.old_rva,
                        AobInfo{ bodySize, off, uniqLen, viceOff, viceCnt, winOff, fullHash });
                } else {
                    aobSize = 0;  // AOB 表截断，后续 Function 不再解析
                }
            } else {
                aobSize = 0;
            }
        }

        // 该符号的 strRefs（按符号顺序同步推进游标；vtable 符号的 nRefs 恒为 0）
        if (strRefCursor != 0) {
            if (strRefCursor + 4 <= size) {
                uint32_t nRefs = 0;
                std::memcpy(&nRefs, data + strRefCursor, 4);
                strRefCursor += 4;
                // 上限必须是"合法数据的最大值"而不是随手取的 256：实测容器里合法 nRefs
                // 最大为 1879，超过 256 的不是损坏。原先 256 会把第一个超标符号判成失步，
                // 之后所有符号的字符串记录被整段丢弃（离线实测：第 3203 个符号起全丢，
                // 5.8 万个符号的 strRefs 失效）。
                if (nRefs <= 8192 && strRefCursor + static_cast<uint64_t>(nRefs) * 4 <= size) {
                    if (nRefs > 0) {
                        sym.strRefOff = static_cast<uint32_t>(strRefData.size());
                        sym.strRefCount = nRefs;
                        strRefData.resize(sym.strRefOff + nRefs);
                        std::memcpy(strRefData.data() + sym.strRefOff, data + strRefCursor, static_cast<size_t>(nRefs) * 4);
                        strRefCursor += static_cast<size_t>(nRefs) * 4;
                    }
                } else {
                    strRefCursor = 0;   // 失步：丢弃剩余 strRefs
                    sym.strRefOff = 0;
                    sym.strRefCount = 0;
                }
            } else {
                strRefCursor = 0;
            }
        }

        const size_t idx = symbols.size();
        symbols.push_back(std::move(sym));
        if (symbols[idx].demangledOff != 0)
            byDemangled.push_back(NameIndexEntry{ HashNameFnv1a(ArenaCStr(nameArena, symbols[idx].demangledOff)), static_cast<uint32_t>(idx) });
        if (symbols[idx].mangledOff != 0)
            byMangled.push_back(NameIndexEntry{ HashNameFnv1a(ArenaCStr(nameArena, symbols[idx].mangledOff)), static_cast<uint32_t>(idx) });
    }
    strRefData.shrink_to_fit();
    auto sortNameIndex = [](NameIndex& ni) {
        std::sort(ni.begin(), ni.end(), [](const NameIndexEntry& a, const NameIndexEntry& b) {
            return a.hash != b.hash ? (a.hash < b.hash) : (a.symIdx < b.symIdx);
        });
        ni.shrink_to_fit();
    };
    sortNameIndex(byDemangled);
    sortNameIndex(byMangled);

    // AOB 块收尾校验：全部 Function 记录解析完必须正好停在块尾（生成端 append_block 只在
    // 块与块之间补 8B 对齐，块内没有尾部填充）。不一致 = 符号表/AOB 不同步 -> 整块丢弃，
    // 符号表与 pdata 表保留（AOB 恢复路径不再参与，fail-closed）。
    if (aobSize != 0 && aobCursor != static_cast<uint64_t>(aobOffset) + aobSize) {
        Logger::Error("SymbolMatch: %s AOB cursor mismatch (consumed=%llu of %u); AOB table dropped",
            sourceTag, static_cast<unsigned long long>(aobCursor - aobOffset), aobSize);
        aobData.clear();
        aobByRva.clear();
    }

    std::lock_guard<std::mutex> lock(g_mutex);
    g_oldPdata = std::move(oldPdata);
    g_oldFingerprint = ComputeTableFingerprint(g_oldPdata);
    g_symbols = std::move(symbols);
    g_vtableSlots = std::move(vtableSlots);
    g_nameArena = std::move(nameArena);
    g_byDemangled = std::move(byDemangled);
    g_byMangled = std::move(byMangled);
    g_headHashByRva = std::move(headHashByRva);
    g_aobData = std::move(aobData);
    g_aobByRva = std::move(aobByRva);
    g_stringArena = std::move(stringArena);
    g_stringOffsets = std::move(stringOffsets);
    g_strRefData = std::move(strRefData);
    g_viceData = std::move(viceData);
    g_aobOrder = std::move(aobOrder);
    g_baseSizeOfImage = m.baseSizeOfImage;
    g_baseTimeDateStamp = m.baseTimeDateStamp;
    g_loaded = true;
    Logger::Log("SymbolMatch: %s loaded pdata=%zu symbols=%zu vtable_symbols=%zu vtable_slots=%u sizeOfImage=0x%08X timestamp=0x%08X",
        sourceTag, g_oldPdata.size(), g_symbols.size(), vtableSymbols, slotCursor,
        g_baseSizeOfImage, g_baseTimeDateStamp);
    return true;
}


bool ParseModuleToContext(const uint8_t* data, size_t size, const ModuleDesc& m, const char* sourceTag,
    bool identicalFastPath = false) {
    if (!ParseModuleData(data, size, m, sourceTag, identicalFastPath)) return false;
    ContextState ctx;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        ctx.imageId = m.imageId;
        ctx.baseSizeOfImage = g_baseSizeOfImage;
        ctx.baseTimeDateStamp = g_baseTimeDateStamp;
        ctx.oldPdata = std::move(g_oldPdata);
        ctx.symbols = std::move(g_symbols);
        ctx.vtableSlots = std::move(g_vtableSlots);
        ctx.nameArena = std::move(g_nameArena);
        ctx.byDemangled = std::move(g_byDemangled);
        ctx.byMangled = std::move(g_byMangled);
        ctx.headHashByRva = std::move(g_headHashByRva);
        ctx.aobData = std::move(g_aobData);
        ctx.aobByRva = std::move(g_aobByRva);
        ctx.stringArena = std::move(g_stringArena);
        ctx.stringOffsets = std::move(g_stringOffsets);
        ctx.strRefData = std::move(g_strRefData);
        ctx.viceData = std::move(g_viceData);
        ctx.aobOrder = std::move(g_aobOrder);
        ctx.oldFingerprint = g_oldFingerprint;
        ctx.loaded = true;
        g_contexts[m.imageId] = std::move(ctx);
    }
    return true;
}

bool ParseContainer(const uint8_t* data, size_t size, const char* sourceTag,
    uint32_t activeExeImageId = 0, const wchar_t* activeExePath = nullptr, const wchar_t* gameCorePath = nullptr) {
    if (size < sizeof(ContainerHeader)) {
        Logger::Log("SymbolMatch: %s container too small (%zu bytes)", sourceTag, size);
        return false;
    }
    ContainerHeader h{};
    std::memcpy(&h, data, sizeof(h));
    if (std::memcmp(h.magic, kSidecarMagic, 4) != 0) {
        Logger::Log("SymbolMatch: %s bad magic", sourceTag);
        return false;
    }
    if (h.version != kSidecarVersion) {
        Logger::Log("SymbolMatch: %s unsupported version %u", sourceTag, h.version);
        return false;
    }
    if (h.moduleCount == 0 || h.moduleCount > 8) {
        Logger::Log("SymbolMatch: %s bad moduleCount=%u (expect 1..8)", sourceTag, h.moduleCount);
        return false;
    }
    const uint64_t tableEnd = static_cast<uint64_t>(h.moduleTableOffset) + h.moduleTableSize;
    if (static_cast<uint64_t>(h.moduleTableOffset) > size || tableEnd > size ||
        h.moduleTableSize < static_cast<uint64_t>(h.moduleCount) * sizeof(ModuleDesc)) {
        Logger::Log("SymbolMatch: %s bad module table", sourceTag);
        return false;
    }
    const uint32_t skipExeId = (activeExeImageId == kHookImageExeDx11) ? kHookImageExeDx12
                             : (activeExeImageId == kHookImageExeDx12) ? kHookImageExeDx11
                             : 0u;
    uint32_t parsedCount = 0;
    for (uint32_t i = 0; i < h.moduleCount; ++i) {
        ModuleDesc m{};
        std::memcpy(&m, data + h.moduleTableOffset + static_cast<uint64_t>(i) * sizeof(ModuleDesc), sizeof(m));
        if (m.imageId != kHookImageExeDx11 && m.imageId != kHookImageExeDx12 &&
            m.imageId != kHookImageGameCoreXP2) {
            Logger::Log("SymbolMatch: %s module %u has unsupported imageId=%u", sourceTag, i, m.imageId);
            return false;
        }
        if (m.baseSizeOfImage == 0 || m.baseTimeDateStamp == 0) {
            Logger::Error("SymbolMatch: %s module %u (image=%u) missing PE identity",
                sourceTag, i, m.imageId);
            return false;
        }
        if (skipExeId != 0u && m.imageId == skipExeId) {
            Logger::Log("SymbolMatch: %s skipping unused exe variant module (image=%u)", sourceTag, m.imageId);
            continue;
        }
        bool identicalHint = false;
        const wchar_t* probePath = (m.imageId == activeExeImageId) ? activeExePath
                                 : (m.imageId == kHookImageGameCoreXP2) ? gameCorePath
                                 : nullptr;
        if (probePath && *probePath) {
            uint32_t rawSz = 0, normSz = 0, ts = 0;
            if (ReadPeIdentityFromFile(probePath, rawSz, normSz, ts) &&
                normSz == m.baseSizeOfImage && ts == m.baseTimeDateStamp) {
                identicalHint = true;
            }
        }
        if (!ParseModuleToContext(data, size, m, sourceTag, identicalHint)) {
            Logger::Error("SymbolMatch: %s module %u (image=%u) parse failed", sourceTag, i, m.imageId);
            return false;
        }
        ++parsedCount;
    }
    Logger::Log("SymbolMatch: %s container modules=%u parsed=%u", sourceTag, h.moduleCount, parsedCount);
    return parsedCount > 0;
}

// 单个来源的原始字节 -> 未压缩 sidecar 字节（"C6SD" 直通，否则按压缩信封解压）。
bool DecodeSidecarBlob(const std::vector<uint8_t>& blob, std::vector<uint8_t>& out, const char* tag) {
    if (blob.size() >= 4 && std::memcmp(blob.data(), kSidecarMagic, 4) == 0) {
        out = blob;
        return true;
    }
    if (DecompressSidecar(blob, out)) return true;
    Logger::Error("SymbolMatch: %s sidecar decompress failed (%zu bytes)", tag, blob.size());
    return false;
}

// 来源 1：Loader 同目录旁路文件 Civ6DllLoader.symdb.bin（开发用覆盖：测新符号库无需重编）。
bool LoadSidecarFromFile(HMODULE runtimeModule, std::vector<uint8_t>& out) {
    if (!runtimeModule) return false;
    wchar_t path[MAX_PATH]{};
    if (!GetModuleFileNameW(runtimeModule, path, MAX_PATH)) return false;
    std::wstring wpath(path);
    const size_t slash = wpath.find_last_of(L"/\\");
    if (slash == std::wstring::npos) return false;
    wpath.resize(slash + 1);
    wpath += kSidecarFileName;
    std::vector<uint8_t> blob;
    if (!ReadWholeFile(wpath.c_str(), blob)) return false;
    return DecodeSidecarBlob(blob, out, "file");
}

// 来源 2：RCDATA 102（部署产物，多模块容器）。
bool LoadSidecarFromResource(HMODULE runtimeModule, std::vector<uint8_t>& out) {
    if (!runtimeModule) return false;
    HRSRC res = FindResourceW(runtimeModule, MAKEINTRESOURCEW(kSidecarResourceId), RT_RCDATA);
    if (!res) return false;
    HGLOBAL glob = LoadResource(runtimeModule, res);
    const DWORD sz = glob ? SizeofResource(runtimeModule, res) : 0;
    const void* ptr = glob ? LockResource(glob) : nullptr;
    if (!ptr || !sz) return false;
    std::vector<uint8_t> blob(static_cast<const uint8_t*>(ptr),
        static_cast<const uint8_t*>(ptr) + sz);
    return DecodeSidecarBlob(blob, out, "rcdata");
}

// 对 pdata 表算版本指纹：对 (size, unwind_hash) 全表字节做 FNV-1a64（每条 size(4) + unwind_hash(8)）
uint64_t ComputeTableFingerprint(const std::vector<PdataSig>& table) {
    std::vector<uint8_t> bytes;
    bytes.reserve(table.size() * 12);
    for (const PdataSig& e : table) {
        uint32_t size = e.size;
        uint64_t uh = e.unwind_hash;
        const uint8_t* sp = reinterpret_cast<const uint8_t*>(&size);
        const uint8_t* up = reinterpret_cast<const uint8_t*>(&uh);
        bytes.insert(bytes.end(), sp, sp + 4);
        bytes.insert(bytes.end(), up, up + 8);
    }
    return NormHash::Fnv1a64(bytes.data(), bytes.size());
}

static uint32_t ChainPrimaryRva(const uint8_t* newBase, uint32_t newImageSize,
    uint32_t beginRva);   // 定义在 FindHostBegin 之前

// 解析目标映像的 .pdata：RUNTIME_FUNCTION 数组 -> (begin_rva, size, unwind_hash) 签名表。
// 参数名 gameCore 是历史命名：exe（DX11/DX12）与 GameCore 都走这里。
// 只依赖"RVA 布局的映像字节"：既可以是已加载模块（HMODULE），也可以是启动时从磁盘
// 映射出来的视图（见 MapImageFromFile）。后者不受 MinHook / 其他 mod 的改写影响。
bool ParseNewPdataFromBase(const uint8_t* base, std::vector<PdataSig>& outTable,
    uint64_t& outFingerprint, uint32_t& outImageSize, uint32_t& outTimeDateStamp,
    uint32_t* outNormalizedImageSize) {
    if (base == nullptr) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const uint32_t imageSize = nt->OptionalHeader.SizeOfImage;
    const uint32_t timeDateStamp = nt->FileHeader.TimeDateStamp;
    const IMAGE_DATA_DIRECTORY& exc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exc.VirtualAddress == 0 || exc.Size == 0) return false;
    if (static_cast<uint64_t>(exc.VirtualAddress) + exc.Size > imageSize) return false;

    const size_t count = exc.Size / sizeof(RUNTIME_FUNCTION);
    std::vector<PdataSig> table;
    table.reserve(count);
    size_t skipped = 0;
    for (size_t i = 0; i < count; ++i) {
        RUNTIME_FUNCTION rf{};
        std::memcpy(&rf, base + exc.VirtualAddress + i * sizeof(RUNTIME_FUNCTION), sizeof(rf));
        const DWORD unwindRva = RuntimeFunctionUnwindRva(rf);
        if (rf.BeginAddress == 0 || rf.EndAddress <= rf.BeginAddress ||
            rf.EndAddress > imageSize || unwindRva == 0) {
            ++skipped;
            continue;
        }
        // unwind_hash：UNWIND_INFO 前 len 字节；
        // len = 4 + 2*CountOfUnwindCodes + (CountOfUnwindCodes&1)*2（CountOfUnwindCodes 为第 3 字节）
        if (static_cast<uint64_t>(unwindRva) + 4 > imageSize) { ++skipped; continue; }
        const uint8_t* unwind = base + unwindRva;
        const uint8_t countOfCodes = unwind[2];
        const uint32_t len = 4u + 2u * countOfCodes + ((countOfCodes & 1u) ? 2u : 0u);
        if (static_cast<uint64_t>(unwindRva) + len > imageSize) { ++skipped; continue; }
        // unwind[1] = SizeOfProlog（UNWIND_INFO offset 1，1 字节），用于 head-hash 的 size 口径
        PdataSig e{ rf.BeginAddress, rf.EndAddress - rf.BeginAddress, NormHash::Fnv1a64(unwind, len), unwind[1] };
        table.push_back(e);
    }
    if (table.empty()) return false;
    std::stable_sort(table.begin(), table.end(),
        [](const PdataSig& a, const PdataSig& b) { return a.begin_rva < b.begin_rva; });

    // 折叠：.pdata 一个条目 != 一个函数。带 UNW_FLAG_CHAININFO 的后续分块
    // 沿 unwind 链回到主入口，size 取到该函数最后一段的末尾。
    // 折叠后一段 = 一个真实函数，size 才是整函数长度 —— 否则 size+unwind
    // 只能描述某个分块，"同构判断"没有意义。
    {
        std::unordered_map<uint32_t, size_t> primaryIdx;
        primaryIdx.reserve(table.size());
        std::vector<PdataSig> folded;
        folded.reserve(table.size());
        for (const PdataSig& e : table) {
            const uint32_t p = ChainPrimaryRva(base, imageSize, e.begin_rva);
            const auto it = primaryIdx.find(p);
            if (it == primaryIdx.end()) {
                primaryIdx[p] = folded.size();
                folded.push_back(PdataSig{ p, e.size, e.unwind_hash, e.prologSize });
            } else {
                PdataSig& f = folded[it->second];
                const uint32_t end = e.begin_rva + e.size;
                if (end > f.begin_rva + f.size) f.size = end - f.begin_rva;
            }
        }
        std::stable_sort(folded.begin(), folded.end(),
            [](const PdataSig& a, const PdataSig& b) { return a.begin_rva < b.begin_rva; });
        table.swap(folded);
    }

    outFingerprint = ComputeTableFingerprint(table);
    outTable = std::move(table);
    outImageSize = imageSize;
    outTimeDateStamp = timeDateStamp;
    if (outNormalizedImageSize != nullptr) {
        *outNormalizedImageSize = NormalizedSizeOfImage(nt);
    }
    if (skipped != 0) {
        Logger::Warn("SymbolMatch: new pdata skipped %zu invalid entries", skipped);
    }
    return true;
}

// 全表序列对齐：窗口哈希锚点 + LIS 锚点链 + 锚点间线性插值 + 头哈希校验

// 前置声明：AlignTables 内部要在"插值/外推之后、内容恢复之前"清一遍弱证据映射，
// 以及在内容恢复之后按调用关系补漏。两者都定义在文件后部。
// 反向调用关系恢复：用"谁调用了它"给仍未被认领的函数定身份。
//
// 正向 vices 只能**校验**已映射的条目（证据来自"我调用了谁"）；反向能**新增**。
// 两个克隆体（模板实例、同构 getter）下游往往完全一样——都调同样几个函数，递归多深
// 都一样；但上游经常不同：一个被 UnitManager 调、另一个被 CityManager 调。
//
// 判据：对未匹配的旧函数 F，取它在旧版里的调用者集合 C（由 vices 反转得到）。
//   · C 必须全部已映射（否则交集语义不成立）
//   · 取这些新调用者各自的 E8 目标集合，求交集
//   · 交集中"落在新表入口且未被占用"的函数恰好 1 个 -> 它就是 F 的新位置
// 全失败即不猜（fail-closed）。
static size_t RecoverByCallers(
    const std::vector<uint32_t>& aobOrder,
    const std::vector<uint32_t>& viceData,
    const std::unordered_map<uint32_t, AobInfo>& aobByRva,
    const std::vector<PdataSig>& oldTable,
    std::vector<uint32_t>& mapping,
    std::vector<uint8_t>& conf,
    const std::vector<PdataSig>& newTable,
    const uint8_t* newBase, uint32_t newImageSize) {
    if (aobOrder.empty() || viceData.empty() || newBase == nullptr) return 0;
    const size_t n = oldTable.size();
    const size_t m = newTable.size();
    if (n == 0 || m == 0) return 0;

    std::vector<uint8_t> newUsed(m, 0);
    for (size_t oi = 0; oi < n; ++oi) {
        if (mapping[oi] != kUnmatched && mapping[oi] < m) newUsed[mapping[oi]] = 1;
    }

    // rva -> 旧 pdata 索引 / 旧 aob 索引
    std::unordered_map<uint32_t, uint32_t> pdataIdxOfRva;
    pdataIdxOfRva.reserve(n);
    for (size_t oi = 0; oi < n; ++oi) pdataIdxOfRva.emplace(oldTable[oi].begin_rva, static_cast<uint32_t>(oi));
    std::unordered_map<uint32_t, uint32_t> aobIdxOfRva;
    aobIdxOfRva.reserve(aobOrder.size());
    for (uint32_t i = 0; i < aobOrder.size(); ++i) aobIdxOfRva.emplace(aobOrder[i], i);

    // 反转 vices：callee 的 aob 索引 -> 调用者 aob 索引列表
    std::vector<std::vector<uint32_t>> callersOf(aobOrder.size());
    for (uint32_t i = 0; i < aobOrder.size(); ++i) {
        const auto it = aobByRva.find(aobOrder[i]);
        if (it == aobByRva.end()) continue;
        const AobInfo& info = it->second;
        for (uint32_t v = 0; v < info.viceCount; ++v) {
            const uint32_t b = info.viceOffset + v * 2;
            if (static_cast<size_t>(b) + 1 >= viceData.size()) break;
            const uint32_t calleeIdx = viceData[b + 1];
            if (calleeIdx < aobOrder.size() && calleeIdx != i) callersOf[calleeIdx].push_back(i);
        }
    }

    // 新函数体里的直接 E8 目标（按需计算并缓存）
    std::unordered_map<uint32_t, std::vector<uint32_t>> tgtCache;
    const auto targetsOf = [&](uint32_t ni) -> const std::vector<uint32_t>& {
        auto it = tgtCache.find(ni);
        if (it != tgtCache.end()) return it->second;
        std::vector<uint32_t> tg;
        const PdataSig& ne = newTable[ni];
        uint64_t endRva = static_cast<uint64_t>(ne.begin_rva) + ne.size;
        if (endRva > newImageSize) endRva = newImageSize;
        // 逐条解码，不能按字节找 0xE8：容器构建期用 HDE 解码，callIndex 只对真正的
        // call 指令计数；字节粗扫会把 lea 的 disp32 里那个 0xE8 也算成一条 call，
        // 于是同一条 vice 在两边指向不同的被调（实测 operator<< 被推成 operator>>）。
        uint64_t va = ne.begin_rva;
        while (va + 5 <= endRva) {
            hde64s hs;
            const unsigned int len = hde64_disasm(newBase + va, &hs);
            if ((hs.flags & F_ERROR) != 0 || len == 0 || len > 15) break;
            if (va + len > endRva) break;
            if (len == 5 && newBase[va] == 0xE8) {
                int32_t rel = 0;
                std::memcpy(&rel, newBase + va + 1, 4);
                const int64_t tgt = static_cast<int64_t>(va) + 5 + rel;
                if (tgt > 0 && tgt < static_cast<int64_t>(newImageSize))
                    tg.push_back(static_cast<uint32_t>(tgt));
            }
            va += len;
        }
        return tgtCache.emplace(ni, std::move(tg)).first->second;
    };

    // 新侧调用点计数（与离线 v6 同口径）：.text 里所有指向目标的 E8 数量。
    // 旧侧 callersOf 记录的是 vices 中指向该 callee 的调用点条目数；两边必须相等，
    // 否则“交集唯一”仍可能是调用者映射错误带来的假唯一。
    std::unordered_map<uint32_t, uint32_t> newCallSites;
    if (newBase != nullptr && newImageSize != 0) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(newBase);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(newBase + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                const auto* sec = IMAGE_FIRST_SECTION(nt);
                const IMAGE_SECTION_HEADER* text = nullptr;
                for (WORD si = 0; si < nt->FileHeader.NumberOfSections; ++si) {
                    if (std::memcmp(sec[si].Name, ".text", 5) == 0) { text = &sec[si]; break; }
                }
                if (text != nullptr) {
                    const uint32_t lo = text->VirtualAddress;
                    uint32_t hi = lo + (text->Misc.VirtualSize < text->SizeOfRawData
                        ? text->Misc.VirtualSize : text->SizeOfRawData);
                    if (hi > newImageSize) hi = newImageSize;
                    for (uint32_t va = lo; va + 5 <= hi; ++va) {
                        if (newBase[va] != 0xE8) continue;
                        int32_t rel = 0;
                        std::memcpy(&rel, newBase + va + 1, 4);
                        const int64_t t2 = static_cast<int64_t>(va) + 5 + rel;
                        if (t2 <= 0 || t2 >= static_cast<int64_t>(newImageSize)) continue;
                        ++newCallSites[static_cast<uint32_t>(t2)];
                    }
                }
            }
        }
    }

    size_t recovered = 0;
    std::unordered_set<uint32_t> inter, cur;
    std::vector<uint32_t> mappedCallers;
    for (size_t oi = 0; oi < n; ++oi) {
        if (mapping[oi] != kUnmatched) continue;
        const auto ait = aobIdxOfRva.find(oldTable[oi].begin_rva);
        if (ait == aobIdxOfRva.end()) continue;
        const std::vector<uint32_t>& C = callersOf[ait->second];
        if (C.empty() || C.size() > 64) continue;   // 调用者过多时判据必然退化

        // 对齐离线 v6：只用**已映射**的调用者求交集，不要求全部调用者都已定位。
        // 旧侧调用者总数仍取全量 C，用于下面“新侧调用点数必须相等”的判据。
        mappedCallers.clear();
        for (uint32_t c : C) {
            const auto pit = pdataIdxOfRva.find(aobOrder[c]);
            if (pit != pdataIdxOfRva.end() && mapping[pit->second] != kUnmatched)
                mappedCallers.push_back(c);
        }
        if (mappedCallers.empty()) continue;
        const size_t oldCallerCount = C.size();

        inter.clear();
        bool first = true;
        for (uint32_t c : mappedCallers) {
            const uint32_t ni = mapping[pdataIdxOfRva[aobOrder[c]]];
            const std::vector<uint32_t>& tg = targetsOf(ni);
            cur.clear();
            cur.insert(tg.begin(), tg.end());
            if (first) { inter = cur; first = false; }
            else {
                for (auto it2 = inter.begin(); it2 != inter.end();) {
                    if (cur.count(*it2) == 0) it2 = inter.erase(it2); else ++it2;
                }
            }
            if (inter.empty()) break;
        }
        if (first || inter.empty()) continue;

        size_t cand = SIZE_MAX;
        size_t cnt = 0;
        for (uint32_t t : inter) {
            const auto lb = std::lower_bound(newTable.begin(), newTable.end(), t,
                [](const PdataSig& e, uint32_t v) { return e.begin_rva < v; });
            if (lb == newTable.end() || lb->begin_rva != t) continue;
            const size_t ni2 = static_cast<size_t>(lb - newTable.begin());
            if (newUsed[ni2]) continue;
            // 数量对得上：新侧指向候选的调用点数量 == 旧侧指向它的 vices 条目数。
            // 这条比“交集唯一”强得多，也是离线 v6 没有 3.1 那类尺寸错配的原因。
            const auto ncs = newCallSites.find(t);
            const uint32_t newSites = (ncs == newCallSites.end()) ? 0 : ncs->second;
            if (newSites != oldCallerCount) continue;
            // 尺寸相容：调用者的映射一错，交集里就会冒出尺寸差一截的"同样被调用"
            // 的函数。跨版本会变长变短，但极少超过 1.5 倍。
            const uint32_t osz = oldTable[oi].size, nsz = newTable[ni2].size;
            if (osz != 0 && nsz != 0) {
                const double rr = static_cast<double>(nsz) / static_cast<double>(osz);
                if (rr < 0.67 || rr > 1.5) continue;
            }
            cand = ni2;
            if (++cnt > 1) break;
        }
        if (cnt != 1) continue;
        mapping[oi] = static_cast<uint32_t>(cand);
        conf[oi] = 1;          // 调用者 call 目标交集 + 调用点数相等：内容证据 -> 强
        newUsed[cand] = 1;
        ++recovered;
    }
    return recovered;
}

size_t VerifyVices(const std::vector<uint32_t>& aobOrder,
    const std::vector<uint32_t>& viceData,
    const std::unordered_map<uint32_t, AobInfo>& aobByRva,
    const std::vector<uint8_t>& aobData,
    const std::vector<PdataSig>& oldTable,
    std::vector<uint32_t>& mapping,
    const std::vector<PdataSig>& newTable,
    const uint8_t* newBase, uint32_t newImageSize,
    const std::vector<uint8_t>* conf = nullptr,
    uint8_t minConfToReject = 0);

// AlignTables 产出的置信度，供后续阶段（末尾的 vice 清洗）使用
std::vector<uint8_t> g_lastConf;

// 沿调用图传播（定义在后面）：提前到 AOB 之前跑
size_t RecoverByCalleePropagation(
    const std::vector<uint32_t>& aobOrder,
    const std::vector<uint32_t>& viceData,
    const std::unordered_map<uint32_t, AobInfo>& aobByRva,
    const std::vector<uint8_t>& aobData,
    const std::vector<PdataSig>& oldTable,
    const std::vector<uint32_t>& mapping,
    const std::vector<PdataSig>& newTable,
    const uint8_t* newBase, uint32_t newImageSize,
    std::unordered_map<uint32_t, uint32_t>& leafMap,
    int maxRounds = 8);

// 字符串反查（定义在后面）：提前到 AOB 之前跑，让字符串证据先占槽位
size_t ResolveLeavesByStrings(
    const std::vector<PdataSig>& oldTable,
    std::vector<uint32_t>& mapping,
    const std::vector<PdataSig>& newTable,
    const uint8_t* newBase, uint32_t newImageSize,
    std::unordered_map<uint32_t, uint32_t>& leafMap);

// 段内配对的区间（对齐阶段先算出来，真正的填充推迟到所有内容证据之后）。
struct GapSeg { size_t ob0, ob1, nb0, nb1; };
std::vector<GapSeg> g_gapSegs;
bool g_deferFill = false;
// 本次运行里是否有映像真的跑过跨版本管线（缓存未命中）。启动流程据此决定
// "匹配完就退出，让用户带缓存重启"还是"直接继续启动"。
std::atomic<bool> g_computedCrossVersion{false};
// 【已放弃：挂起其他线程】
//
// 曾经在这里 SuspendThread 全进程，想在匹配期间冻结游戏主线程。实测**必然死锁**：
// 被挂起的线程里总有一个正握着 CRT 堆锁（停在 malloc 内部），而匹配管线随后要分配
// 内存（vector/unordered_map 扩容），于是永远等不到那把锁。日志停在
//     SymbolMatch: header identity and pdata both differ -> cross-version matching
// 之后不再前进，正是挂在 AlignTables 的第一次分配上。
//
// 要安全挂起就必须保证挂起期间零分配（预分配 arena），代价远大于收益；
// 而且"匹配完立刻 ExitProcess"本身已经杜绝了游戏把状态跑脏：
//   匹配期间游戏主线程最多多跑几秒，随后进程被我们结束；下次启动带缓存秒过。
// 所以这里不做任何线程操作。

size_t FillGapsDeferred(const std::vector<PdataSig>& oldTable,
    const std::vector<PdataSig>& newTable,
    std::vector<uint32_t>& mapping,
    std::vector<uint8_t>& conf,
    const std::vector<uint32_t>& aobOrder,
    const std::vector<uint32_t>& viceData,
    const uint8_t* newBase,
    uint32_t newImageSize);

std::vector<uint32_t> AlignTables(
    const std::vector<PdataSig>& oldTable,
    const std::vector<PdataSig>& newTable,
    const std::unordered_map<uint32_t, uint64_t>& headHashByRva,
    const uint8_t* newBase,
    uint32_t newImageSize,
    size_t& outAnchors,
    std::unordered_map<uint32_t, uint32_t>* earlyLeaf = nullptr) {
    const size_t n = oldTable.size();
    const size_t m = newTable.size();
    std::vector<uint32_t> mapping(n, kUnmatched);
    // 新槽位占用表：内容证据（头哈希/AOB/调用关系）与最后的插值共用这一份，
    // 插值只填没人占的槽位。
    std::vector<uint8_t> occupied(m, 0);
    // 置信度：1=强（唯一匹配 / 头哈希 / 多调用者交集）
    //         2=中（64 字节 AOB）
    //         3=低（LIS 段内配对，可被后续清洗撤销）
    std::vector<uint8_t> conf(n, 0);
    outAnchors = 0;
    if (n == 0 || m == 0) return mapping;

    const auto keyOf = [](const PdataSig& e) -> uint64_t {
        return (static_cast<uint64_t>(e.size) << 32) ^ e.unwind_hash;
    };

    // new 表窗口索引：键 -> 索引列表
    std::unordered_map<uint64_t, std::vector<size_t>> newByKey;
    newByKey.reserve(m);
    for (size_t i = 0; i < m; ++i) newByKey[keyOf(newTable[i])].push_back(i);

    // 锚点选取：old 单条签名在 new 中候选唯一且未被占用
    struct Anchor { size_t oldIdx; size_t newIdx; };
    std::vector<Anchor> anchors;
    std::vector<uint8_t> newUsed(m, 0);
    for (size_t oi = 0; oi < n; ++oi) {
        const uint64_t key = keyOf(oldTable[oi]);
        const auto it = newByKey.find(key);
        if (it == newByKey.end() || it->second.size() != 1) continue;
        const size_t ni = it->second[0];
        if (newUsed[ni]) continue;
        newUsed[ni] = 1;
        anchors.push_back({ oi, ni });
    }
    std::stable_sort(anchors.begin(), anchors.end(),
        [](const Anchor& a, const Anchor& b) { return a.oldIdx < b.oldIdx; });

    // LIS：按 oldIdx 已升序，对 newIdx 求严格递增最长锚点链（贪心）
    std::vector<size_t> tails, tailIdx, prev(anchors.size(), SIZE_MAX);
    for (size_t i = 0; i < anchors.size(); ++i) {
        const size_t ni = anchors[i].newIdx;
        const auto it = std::lower_bound(tails.begin(), tails.end(), ni);
        const size_t pos = static_cast<size_t>(it - tails.begin());
        if (pos != 0) prev[i] = tailIdx[pos - 1];
        if (it == tails.end()) {
            tails.push_back(ni);
            tailIdx.push_back(i);
        } else {
            *it = ni;
            tailIdx[pos] = i;
        }
    }
    std::vector<Anchor> chain;
    if (!tailIdx.empty()) {
        size_t cur = tailIdx.back();
        while (cur != SIZE_MAX) {
            chain.push_back(anchors[cur]);
            cur = prev[cur];
        }
        std::reverse(chain.begin(), chain.end());
    }
    outAnchors = chain.size();
    // 第一步只认「唯一匹配」本身：所有锚点全部采纳，LIS 只用于划分插值区间。
    // 之前只用链上的锚点，等于用「地址必须递增」这条位置假设否决唯一证据。
    // 链上的锚点顺序一致 -> 强；链外的（破坏地址递增）-> 中，可被后续证据否决
    {
        std::unordered_set<size_t> chainOld;
        chainOld.reserve(chain.size());
        for (const Anchor& a : chain) chainOld.insert(a.oldIdx);
        for (const Anchor& a : anchors) {
            mapping[a.oldIdx] = static_cast<uint32_t>(a.newIdx);
            conf[a.oldIdx] = chainOld.count(a.oldIdx) ? 1 : 2;
            if (a.newIdx < m) occupied[a.newIdx] = 1;
        }
    }

    // 区间填充与两端外推：按 key 顺序单调配对，不再用"线性摊派 + 签名相等守卫"。
    // （实际调用推迟到内容证据之后，见本函数末尾的 fillAll）
    //
    // 线性摊派的致命点：区间内新版删掉一个函数时，跨度差会被平均摊到整段，后半个区间
    // 整体漂一位——落点签名恰好相等的条目被接受（错），不相等的被丢弃（本来是对的）。
    // 实测 DX11 有一对孪生函数（size/unwind 全同、新旧表里都相邻）因此一个丢失、
    // 另一个顶到对方的新位置上。
    //
    // 单调配对按 key 顺序消耗新侧同 key 条目：两张 .pdata 同序，删掉一个只让后面整体
    // 前移一位，不会整段漂。lastj 保证结果严格递增（真需要 >1 对 1 时才用共享槽位）。
    const auto fillByKey = [&](size_t oldBegin, size_t oldEnd, size_t newBegin, size_t newEnd) {
        if (oldBegin >= oldEnd || newBegin >= newEnd) return;
        if (oldEnd > n) oldEnd = n;
        if (newEnd > m) newEnd = m;
        std::unordered_map<uint64_t, std::vector<size_t>> seg;
        seg.reserve((newEnd - newBegin) * 2);
        // 已被内容证据占住的新槽位不参与配对：插值只填剩下的空位
        for (size_t ni = newBegin; ni < newEnd; ++ni) {
            if (occupied[ni]) continue;
            seg[keyOf(newTable[ni])].push_back(ni);
        }
        std::unordered_map<uint64_t, size_t> ptr;
        ptr.reserve(seg.size() * 2);
        size_t lastj = 0;
        bool haveLast = false;
        for (size_t oi = oldBegin; oi < oldEnd; ++oi) {
            if (mapping[oi] != kUnmatched) continue;
            const uint64_t key = keyOf(oldTable[oi]);
            const auto sit = seg.find(key);
            if (sit == seg.end()) continue;
            const std::vector<size_t>& lst = sit->second;
            size_t& p = ptr[key];
            while (p < lst.size() && haveLast && lst[p] <= lastj) ++p;
            if (p >= lst.size()) continue;
            mapping[oi] = static_cast<uint32_t>(lst[p]);
            conf[oi] = 3;
            occupied[lst[p]] = 1;
            lastj = lst[p];
            haveLast = true;
            ++p;
        }
    };

    // 注意：这里**不**立刻做段内配对。内容证据（头哈希 / AOB / 调用关系）先占新侧槽位，
    // 位置插值最后只填空位——否则插值"按位次猜"出来的条目会占住槽位，
    // 让后面的 AOB 恢复拿不到位置（实测 GameCore：AOB 恢复 21 -> 561）。
    auto fillAll = [&]() {
        for (size_t k = 0; k + 1 < chain.size(); ++k) {
            fillByKey(chain[k].oldIdx + 1, chain[k + 1].oldIdx,
                      chain[k].newIdx + 1, chain[k + 1].newIdx);
        }
        if (!chain.empty()) {
            // 首锚点之前 / 末锚点之后：同一规则（单调配对），不再按固定偏移平移。
            fillByKey(0, chain.front().oldIdx, 0, chain.front().newIdx);
            fillByKey(chain.back().oldIdx + 1, n, chain.back().newIdx + 1, m);
        }
    };
    // 推迟模式：只把区间导出来，填充留到 BuildNewTableImpl 末尾。
    g_gapSegs.clear();
    if (g_deferFill) {
        for (size_t k = 0; k + 1 < chain.size(); ++k) {
            g_gapSegs.push_back({chain[k].oldIdx + 1, chain[k + 1].oldIdx,
                                 chain[k].newIdx + 1, chain[k + 1].newIdx});
        }
        if (!chain.empty()) {
            g_gapSegs.push_back({0, chain.front().oldIdx, 0, chain.front().newIdx});
            g_gapSegs.push_back({chain.back().oldIdx + 1, n, chain.back().newIdx + 1, m});
        }
    }

    // 头哈希校验（提升置信度）：有 normHeadHash 的 Function，比对 new 函数头 min(SizeOfProlog,32) 字节
    if (!headHashByRva.empty() && newBase != nullptr) {
        size_t verified = 0;
        size_t rejected = 0;
        for (size_t oi = 0; oi < n; ++oi) {
            if (mapping[oi] == kUnmatched) continue;
            const auto hit = headHashByRva.find(oldTable[oi].begin_rva);
            if (hit == headHashByRva.end()) continue;  // 纯 pdata 无符号 -> 跳过
            const size_t ni = mapping[oi];
            const PdataSig& ne = newTable[ni];
            // headLen 用 SizeOfProlog（序言大小），与 sidecar 生成端 normHeadHash 口径一致。
            // 序言是函数身份最稳定的信号，两边都从各自 UNWIND_INFO 读 SizeOfProlog（unwind[1]）。
            const size_t headLen = ne.prologSize < 32 ? ne.prologSize : 32;
            if (headLen == 0 ||
                static_cast<uint64_t>(ne.begin_rva) + headLen > newImageSize) {
                continue;
            }
            const uint64_t actual = HeadHashOf(newBase, newImageSize, ne, headLen);
            if (actual == hit->second) {
                ++verified;
            } else {
                mapping[oi] = kUnmatched;
                ++rejected;
            }
        }
        if (rejected != 0) {
            Logger::Warn("SymbolMatch: head-hash rejected %zu matches, verified %zu", rejected, verified);
        }
    }

    // 字符串反查提前：字符串是内容证据，比 64 字节 AOB 更强，先占槽位。
    // 它只写 leafMap，不动 pdata 的 mapping；AOB 阶段会把这里占住的槽位视为已用。
    if (earlyLeaf != nullptr && !g_symbols.empty() && !g_stringOffsets.empty() && newBase != nullptr) {
        const size_t strEarly = ResolveLeavesByStrings(oldTable, mapping, newTable,
            newBase, newImageSize, *earlyLeaf);
        if (strEarly != 0) {
            Logger::Log("SymbolMatch: early string recovery matched %zu", strEarly);
        }
    }

    // 调用图传播（深度 3，强）：用已定位函数调用了谁，去定位被调函数。
    // 放在 AOB 之前——它同样是内容证据，比 64 字节指纹更可靠。
    if (earlyLeaf != nullptr && !g_aobOrder.empty() && !g_viceData.empty()) {
        // 轮数原来写死 3，但第 3 轮实测还能收 3,940 条（离线镜像跑到 8 轮才收敛）。
        // 传 8 与离线镜像同口径；函数内部 still 是"这一轮没新增就 break"。
        const size_t propEarly = RecoverByCalleePropagation(g_aobOrder, g_viceData,
            g_aobByRva, g_aobData, oldTable, mapping, newTable, newBase, newImageSize,
            *earlyLeaf, 8);
        if (propEarly != 0) {
            Logger::Log("SymbolMatch: early propagation (depth3) matched %zu", propEarly);
        }
    }

    // 弱证据清洗：锚点只占三成，其余六成多是插值/外推推出来的，而它们只是"按位次猜"。
    // 这些猜测会占住 new 侧槽位，后面几段（头哈希恢复、AOB 恢复、叶子 AOB）都有"未占用"检查，
    // 槽被错占就轮不到正确函数。所以在进入任何内容恢复之前，先按 vice 关系把站不住的撤掉。
    // 上面的头哈希校验只覆盖有符号且序言 >=1 字节的条目（实测只否掉十几条），不够。
    if (!g_viceData.empty() && !g_aobOrder.empty()) {
        // 强置信度（唯一匹配 / 头哈希 / 多调用者交集）不参与撤销：
        // 它们要么是内容证据直接给出，要么由调用关系交叉确认；
        // vice 只能否决插值/单点 AOB 这类弱证据。
        // 已有映射的字节校验：传播按「宿主第 N 条 call 指向谁」推、序号会漂，
        // 插值更是纯猜。有指纹的条目在这里过一遍字节确认，不符即撤销，
        // 把槽位让给后面的头哈希 / AOB / vtable（fail-closed，不会静默调错）。
        {
            size_t aobRevoked = 0;
            for (size_t i = 0; i < n; ++i) {
                if (mapping[i] == kUnmatched) continue;
                const auto ita = g_aobByRva.find(oldTable[i].begin_rva);
                if (ita == g_aobByRva.end()) continue;
                const AobInfo& inf = ita->second;
                if (inf.bodySize < 4) continue;
                if (inf.dataOffset + static_cast<size_t>(inf.bodySize) * 2 > g_aobData.size()) continue;
                const uint8_t* cand = nullptr;
                if (newBase != nullptr) {
                    const uint32_t at = newTable[mapping[i]].begin_rva;
                    if (static_cast<uint64_t>(at) + inf.bodySize <= newImageSize) cand = newBase + at;
                }
                if (cand == nullptr) continue;
                const uint8_t* body = g_aobData.data() + inf.dataOffset;
                const uint8_t* mask = body + inf.bodySize;
                bool ok = true;
                for (size_t k = 0; k < inf.bodySize; ++k) {
                    if (mask[k] && cand[k] != body[k]) { ok = false; break; }
                }
                if (!ok) {
                    mapping[i] = kUnmatched;
                    conf[i] = 0;
                    ++aobRevoked;
                }
            }
            if (aobRevoked != 0) Logger::Log("SymbolMatch: aob-check revoked %zu", aobRevoked);
        }

        const size_t rejected = VerifyVices(g_aobOrder, g_viceData, g_aobByRva, g_aobData,
            oldTable, mapping, newTable, newBase, newImageSize, &conf, 2);
        if (rejected != 0) {
            Logger::Log("SymbolMatch: early vice clean rejected %zu of %zu", rejected, n);
        }
    }

    // 头 hash 全表恢复：经过"锚点链 + 插值 + 外推 + 头 hash 校验"后仍 kUnmatched、
    // 且 sidecar 里带序言头 hash 的 old 条目，用 SizeOfProlog 口径的头 hash 在**整张新表**
    // 里做唯一匹配。
    //
    // 为什么去掉"区间内"限制：布局整体重排时，前后锚点划出的区间本身就不对，区间搜索会漏掉
    // 正确答案。头 hash 是内容证据（序言字节），与位置无关，全表搜索比区间推断更可靠。
    // 判据只有"唯一未被占用"才采纳：同序言的函数很多，非唯一一律不猜。
    if (!headHashByRva.empty() && newBase != nullptr) {
        // 反占用表
        std::vector<uint8_t> newUsed(m, 0);
        for (size_t oi = 0; oi < n; ++oi) {
            if (mapping[oi] != kUnmatched && mapping[oi] < m) newUsed[mapping[oi]] = 1;
        }
        // 新侧索引：序言头 hash -> 条目列表（一次 O(m)）
        std::unordered_map<uint64_t, std::vector<size_t>> newByHead;
        newByHead.reserve(m);
        for (size_t ni = 0; ni < m; ++ni) {
            const PdataSig& ne = newTable[ni];
            const size_t headLen = ne.prologSize < 32 ? ne.prologSize : 32;
            if (headLen == 0) continue;   // 无 prolog（thunk/叶子）：本判据用不上
            if (static_cast<uint64_t>(ne.begin_rva) + headLen > newImageSize) continue;
            const uint64_t h = HeadHashOf(newBase, newImageSize, ne, headLen);
            newByHead[h].push_back(ni);
        }
        size_t recovered = 0;
        size_t ambiguous = 0;
        size_t sizePref = 0;
        size_t aobRejected = 0;
        // 头哈希只覆盖函数前 min(prolog,32) 字节，前缀撞车是常态。容器里每个函数都带
        // 函数体 AOB（61~64 字节带掩码），拿它把候选再筛一遍——实测能把"61 字节的函数
        // 配到 109 字节的那个身上"这类错配挡掉（那种候选前 32 字节相同、后面完全不同）。
        // 尺寸比值上限。头哈希只看前缀，挡不住"61 字节的函数配到 109 字节那个身上"
        // （实测 size 差 78% 仍通过）。跨版本函数确实会长大/缩小，但幅度极少超过
        // 1.5 倍；超过就当作另一个函数。
        const auto sizeCompatible = [](uint32_t oldSz, uint32_t newSz) -> bool {
            if (oldSz == 0 || newSz == 0) return true;
            const double r = static_cast<double>(newSz) / static_cast<double>(oldSz);
            return r >= 0.67 && r <= 1.5;
        };
        for (size_t oi = 0; oi < n; ++oi) {
            if (mapping[oi] != kUnmatched) continue;
            const auto hit = headHashByRva.find(oldTable[oi].begin_rva);
            if (hit == headHashByRva.end()) continue;
            const auto it = newByHead.find(hit->second);
            if (it == newByHead.end()) continue;
            // 候选里优先挑 size 完全相同的。头哈希只覆盖函数前 min(prolog,32) 字节，
            // 模板族/样板函数的前缀经常一模一样，于是会把 61 字节的函数配到 109 字节的
            // 那个身上（实测 size 差 48 字节仍通过）。而正确的那个候选往往 size 完全对得上，
            // 只是不在"唯一"的名单里。先按 size 收一次，能唯一就采用。
            size_t matchIdx = SIZE_MAX;
            size_t matchCount = 0;
            {
                size_t sameSize = SIZE_MAX, sameCount = 0;
                for (size_t ni : it->second) {
                    if (newUsed[ni]) continue;
                    if (newTable[ni].size != oldTable[oi].size) continue;
                    sameSize = ni;
                    if (++sameCount > 1) break;
                }
                if (sameCount == 1) matchIdx = sameSize;
            }
            if (matchIdx != SIZE_MAX) {
                mapping[oi] = static_cast<uint32_t>(matchIdx);
                conf[oi] = 1;
                newUsed[matchIdx] = 1;
                ++recovered;
                ++sizePref;
                continue;
            }
            for (size_t ni : it->second) {
                if (newUsed[ni]) continue;
                if (!sizeCompatible(oldTable[oi].size, newTable[ni].size)) { ++aobRejected; continue; }
                matchIdx = ni;
                ++matchCount;
                if (matchCount > 1) break;
            }
            if (matchCount == 1) {
                mapping[oi] = static_cast<uint32_t>(matchIdx);
                conf[oi] = 1;                    // 头哈希恢复 -> 强
                newUsed[matchIdx] = 1;
                ++recovered;
            } else if (matchCount > 1) {
                ++ambiguous;
            }
        }
        Logger::Log("SymbolMatch: head-hash size-preferred %zu, size-rejected %zu",
            sizePref, aobRejected);
        Logger::Log("SymbolMatch: head-hash global recovery matched %zu (ambiguous %zu)",
            recovered, ambiguous);
    }

    // 函数体 AOB 恢复：对上一阶段后仍 kUnmatched、且 sidecar 里带函数体 AOB 的 old 条目，
    // 在**整张新表**的函数入口处用归一化字节（body+mask）做唯一 AOB 搜索。
    //
    // 早期版本只在"前后已匹配锚点围出的区间"内搜。区间搜索便宜，但它依赖前后锚点本身正确：
    // 布局整体重排时区间就不对，正确答案落在区间外就被漏掉。这条理由对内容证据同样成立
    // （上一段给头哈希恢复写下的结论），而 AOB 的证据比序言哈希强一个量级，更没理由困在区间里。
    //
    // 搜索空间取**新表的 pdata 入口**，不是 .text 每个字节：命中最终本来就要求正好落在某个
    // begin_rva 上，直接在入口处比对是等价且廉价的；逐字节扫 16MB 是 O(未匹配数 × 16MB)，不可接受。
    // 代价是"该字节串是否在别的函数体中段也出现过"不再检查——那种情形本就不该认（代码被内联进
    // 别的函数时，AOB 出现在宿主中段而不是它的入口），后面 VerifyVices 还会再筛一遍。
    if (!g_aobByRva.empty() && newBase != nullptr) {
        std::vector<uint8_t> newUsed(m, 0);
        {
            size_t pre = 0;
            for (uint32_t v : mapping) if (v != kUnmatched) ++pre;
            Logger::Log("SymbolMatch: [aob] 进入 AOB 阶段时 mapping 已占 %zu/%zu (%.2f%%)",
                pre, n, n ? 100.0 * static_cast<double>(pre) / static_cast<double>(n) : 0.0);
        }
        // 反查：这个新槽是被哪个旧条目占的（UINT32_MAX = 空）。用来判断"占着它的
        // 证据比 AOB 弱还是强"——弱的话 AOB 这条更强的证据不该让位。
        std::vector<uint32_t> newOwner(m, UINT32_MAX);
        for (size_t oi = 0; oi < n; ++oi) {
            if (mapping[oi] != kUnmatched && mapping[oi] < m) {
                newUsed[mapping[oi]] = 1;
                newOwner[mapping[oi]] = static_cast<uint32_t>(oi);
            }
        }
        size_t dTakenByWeak = 0, dTakenByStrong = 0;
        // 对齐离线镜像：这里**只**把 pdata mapping 占的槽算作已用，字符串阶段写进
        // leafMap 的叶子槽不算。离线 runAobRecovery 的 newUsed 就是这么建的——
        // 它因此能多收一倍 AOB（10,482 vs 5,235）。抢占的后果由后面的唯一性收口兜底。

        // 新表入口前 8 字节索引。绝大多数 AOB 的最长必配段从偏移 0 起，走这条 O(1) 路径；
        // 少数从别处起的走线性扫描兜底（那种情况下 seedOff 各不相同，建索引反而不划算）。
        std::unordered_map<uint64_t, std::vector<uint32_t>> byHead8;
        byHead8.reserve(m);
        for (size_t ni = 0; ni < m; ++ni) {
            const PdataSig& ne = newTable[ni];
            if (static_cast<uint64_t>(ne.begin_rva) + 8 > newImageSize) continue;
            uint64_t k = 0;
            std::memcpy(&k, newBase + ne.begin_rva, 8);
            byHead8[k].push_back(static_cast<uint32_t>(ni));
        }

        size_t recovered = 0;
        // 未匹配条目的 AOB 卡点分布：不数出来就不知道下一个该修哪个判据
        size_t dNoInfo = 0, dBodySmall = 0, dSeedShort = 0, dNoSeedHit = 0;
        size_t dAllUsed = 0, dMultiNoFull = 0, dMultiNoUniq = 0;
        for (size_t oi = 0; oi < n; ++oi) {
            if (mapping[oi] != kUnmatched) continue;
            const auto it = g_aobByRva.find(oldTable[oi].begin_rva);
            if (it == g_aobByRva.end()) { ++dNoInfo; continue; }
            const AobInfo& info = it->second;
            if (info.bodySize < 8 ||
                info.dataOffset + static_cast<size_t>(info.bodySize) * 2 > g_aobData.size()) {
                ++dBodySmall;
                continue;
            }
            const uint8_t* body = g_aobData.data() + info.dataOffset;
            const uint8_t* mask = body + info.bodySize;

            // 最长连续必配段（通配字节当不了种子），取其前 8 字节
            size_t seedOff = 0, seedLen = 0, cur = 0, curStart = 0;
            for (size_t k = 0; k < info.bodySize; ++k) {
                if (mask[k]) {
                    if (cur == 0) curStart = k;
                    if (++cur > seedLen) { seedLen = cur; seedOff = curStart; }
                } else {
                    cur = 0;
                }
            }
            if (seedLen < 8) { ++dSeedShort; continue; }
            uint64_t seed = 0;
            std::memcpy(&seed, body + seedOff, 8);

            std::vector<uint32_t> scanned;
            const std::vector<uint32_t>* cands = nullptr;
            if (seedOff == 0 && info.windowOffset == 0) {
                const auto f = byHead8.find(seed);
                if (f != byHead8.end()) cands = &f->second;
            } else {
                scanned.reserve(m);
                for (size_t ni = 0; ni < m; ++ni) {
                    const PdataSig& ne = newTable[ni];
                    const uint64_t so2 = static_cast<uint64_t>(ne.begin_rva) + info.windowOffset + seedOff;
                    if (so2 + 8 > newImageSize) continue;
                    if (std::memcmp(newBase + so2, &seed, 8) == 0) {
                        scanned.push_back(static_cast<uint32_t>(ni));
                    }
                }
                cands = &scanned;
            }
            if (cands == nullptr) { ++dNoSeedHit; continue; }

            // 先把所有命中候选收集起来（上限 8 个，再多也没意义）
            uint32_t matched[8];
            size_t matchCount = 0;
            for (uint32_t ni : *cands) {
                if (newUsed[ni]) {
                    // 先只统计：占用者是纯位置插值（conf>=3）时，说明 AOB 这条更强的证据
                    // 被猜测挡掉了。量出占比再决定要不要允许抢占。
                    const uint32_t own = newOwner[ni];
                    if (own != UINT32_MAX && own < conf.size() && conf[own] >= 3) ++dTakenByWeak;
                    else ++dTakenByStrong;
                    continue;
                }
                const PdataSig& ne = newTable[ni];
                // 滑窗条目：窗口在旧函数里是从 start+windowOffset 取的，新侧也按同一
                // 偏移比对。这样命中必然对齐到候选函数起点，不需要"减偏移再猜起点"。
                const uint64_t base2 = static_cast<uint64_t>(ne.begin_rva) + info.windowOffset;
                if (base2 + info.bodySize > newImageSize) continue;
                const uint8_t* p2 = newBase + base2;
                bool ok = true;
                for (size_t k = 0; k < info.bodySize; ++k) {
                    if (mask[k] && p2[k] != body[k]) { ok = false; break; }
                }
                if (!ok) continue;
                if (matchCount < 8) matched[matchCount] = ni;
                ++matchCount;
                if (matchCount > 8) break;
            }
            if (matchCount == 0) { ++dAllUsed; continue; }
            uint32_t matchIdx = matched[0];
            if (matchCount > 1) {
                // 并列时用全函数体哈希裁决——只加分，不否决：
                // 实测跨版本稳定率 99.1%，不一致的多半是结构体字段偏移变了，
                // 所以哈希对不上时不能否定候选，只用来在多个候选里挑。
                if (info.fullHash == 0) { ++dMultiNoFull; continue; }
                const PeNormGeo geo = GetPeNormGeo(newBase, newImageSize);
                uint32_t pick = 0;
                size_t nEq = 0;
                for (size_t m2 = 0; m2 < matchCount && m2 < 8; ++m2) {
                    const PdataSig& e2 = newTable[matched[m2]];
                    if (static_cast<uint64_t>(e2.begin_rva) + e2.size > newImageSize) continue;
                    NormHash::Context hc;
                    hc.codeRva = e2.begin_rva;
                    hc.funcBegin = e2.begin_rva;
                    hc.funcEnd = e2.begin_rva + e2.size;
                    hc.dataFloor = geo.dataFloor;
                    hc.imageSize = geo.imageSize;
                    if (NormHash::MaskedBodyHash(newBase + e2.begin_rva, e2.size, hc)
                        == info.fullHash) {
                        pick = matched[m2];
                        if (++nEq > 1) break;
                    }
                }
                if (nEq != 1) { ++dMultiNoUniq; continue; }   // 没挑出唯一
                matchIdx = pick;
            }
            mapping[oi] = static_cast<uint32_t>(matchIdx);
            conf[oi] = 2;                        // 64 字节 AOB -> 中
            newUsed[matchIdx] = 1;
            newOwner[matchIdx] = static_cast<uint32_t>(oi);
            ++recovered;
        }
        if (recovered != 0) {
            Logger::Log("SymbolMatch: body-AOB recovery matched %zu", recovered);
        }
        Logger::Log("SymbolMatch: [aob] 未命中卡点: 无AOB %zu、body<8 %zu、必配段<8 %zu、"
                    "种子无命中 %zu、候选全被占 %zu、多解无全哈希 %zu、多解挑不出 %zu",
            dNoInfo, dBodySmall, dSeedShort, dNoSeedHit, dAllUsed, dMultiNoFull, dMultiNoUniq);
        Logger::Log("SymbolMatch: [aob] 被占用的候选: 占用者是插值/弱证据 %zu、是强证据 %zu",
            dTakenByWeak, dTakenByStrong);
    }

    // 反向调用关系恢复：最后一道新增判据。前面几段都是"这个函数长什么样"，
    // 这一段是"谁调用了它"——对下游完全相同的克隆体是唯一还站得住的证据。
    if (!g_aobOrder.empty() && !g_viceData.empty()) {
        const size_t callerHit = RecoverByCallers(g_aobOrder, g_viceData, g_aobByRva,
            oldTable, mapping, conf, newTable, newBase, newImageSize);
        if (callerHit != 0) {
            Logger::Log("SymbolMatch: caller-side recovery matched %zu", callerHit);
        }
    }

    // 内容证据全部跑完，剩下的空位才交给位置插值（段内单调配对 + 两端外推）。
    // 顺序很关键：先插值的话，它按位次猜出来的条目会占住新槽位，
    // 让头哈希 / AOB / 调用关系恢复拿不到位置（实测 AOB 恢复 21 -> 561）。
    for (size_t i = 0; i < n; ++i) {
        if (mapping[i] != kUnmatched && mapping[i] < m) occupied[mapping[i]] = 1;
    }
    // 段内配对的位置很关键：必须在传播/调用者之后（否则按位次猜的条目会占住槽位），
    // 但必须在叶子 AOB 与 vtable 之前——vtable 定位依赖"已映射的 pdata 槽位"做锚点，
    // 挪到最后会让 vtable 从 4,652 掉到 2,830，连带丢掉三千多条叶子映射。
    // 段内配对推迟到 vtable 之前（BuildNewTable 里调用 FillGapsDeferred）：
    // 它是纯位置猜测，实测错误率高，越晚跑占的槽位越少；但仍要在 vtable 之前，
    // 因为 vtable 定位靠"已映射的 pdata 槽位"做锚点。
    if (!g_deferFill) fillAll();

    g_lastConf = conf;   // 交给后续阶段做「强置信度不撤销」
    return mapping;
}


// 段内配对（推迟版）：内容证据全部跑完之后，把仍然空着的槽位按位次单调填上。
// 与旧实现的唯一区别是时机——先填会占住槽位，后面的传播/字符串/AOB 全被 occupied 挡掉。
size_t FillGapsDeferred(const std::vector<PdataSig>& oldTable,
    const std::vector<PdataSig>& newTable,
    std::vector<uint32_t>& mapping,
    std::vector<uint8_t>& conf,
    const std::vector<uint32_t>& aobOrder,
    const std::vector<uint32_t>& viceData,
    const uint8_t* newBase,
    uint32_t newImageSize) {
    const size_t n = oldTable.size();
    const size_t m = newTable.size();
    if (n == 0 || m == 0 || g_gapSegs.empty()) return 0;
    const auto keyOf = [](const PdataSig& e) -> uint64_t {
        return (static_cast<uint64_t>(e.size) << 32) ^ e.unwind_hash;
    };
    std::vector<uint8_t> used(m, 0);
    for (uint32_t v : mapping) if (v != kUnmatched && v < m) used[v] = 1;

    // 调用者数量判据：同名函数族（GetHash<T>/GetName<T>）字节上分不开，
    // 但"被 call 的次数"往往不同——位置推断只在这个数也一致时才落子。
    // 旧侧来自容器 vices（只数 E8，不数 lea），新侧在这里扫一遍 .text。
    std::unordered_map<uint32_t, uint32_t> oldCallerCnt;
    std::unordered_map<uint32_t, uint32_t> newCallerCnt;
    if (!viceData.empty() && !aobOrder.empty()) {
        for (size_t i = 0; i + 1 < viceData.size(); i += 2) {
            const uint32_t raw = viceData[i];
            if (raw & 0x80000000u) continue;
            const uint32_t calleeIdx = viceData[i + 1];
            if (calleeIdx < aobOrder.size()) ++oldCallerCnt[aobOrder[calleeIdx]];
        }
    }
    if (newBase != nullptr && newImageSize != 0) {
        for (uint32_t va = 0; va + 5 <= newImageSize; ++va) {
            if (newBase[va] != 0xE8) continue;
            int32_t rel = 0;
            std::memcpy(&rel, newBase + va + 1, 4);
            const int64_t t2 = static_cast<int64_t>(va) + 5 + rel;
            if (t2 <= 0 || t2 >= static_cast<int64_t>(newImageSize)) continue;
            ++newCallerCnt[static_cast<uint32_t>(t2)];
        }
    }
    const bool useCallerCnt = !oldCallerCnt.empty() && !newCallerCnt.empty();

    size_t added = 0;
    // 分段配对比整表配对高一个数量级（17,628 vs 1,788）——整段的 lastj 跨全表
    // 延续，某个 key 的指针一过头后面就全填不上。所以保留按锚点分段。
    for (const GapSeg& s : g_gapSegs) {
        if (s.ob0 >= s.ob1 || s.nb0 >= s.nb1) continue;
        const size_t ob1 = s.ob1 < n ? s.ob1 : n;
        const size_t nb1 = s.nb1 < m ? s.nb1 : m;
        std::unordered_map<uint64_t, std::vector<size_t>> seg;
        seg.reserve((nb1 - s.nb0) * 2);
        for (size_t j = s.nb0; j < nb1; ++j) {
            if (used[j]) continue;
            seg[keyOf(newTable[j])].push_back(j);
        }
        std::unordered_map<uint64_t, size_t> ptr;
        size_t lastj = 0;
        bool haveLast = false;
        for (size_t i = s.ob0; i < ob1; ++i) {
            if (mapping[i] != kUnmatched) continue;
            const auto sit = seg.find(keyOf(oldTable[i]));
            if (sit == seg.end()) continue;
            const std::vector<size_t>& lst = sit->second;
            size_t& p = ptr[keyOf(oldTable[i])];
            while (p < lst.size() && haveLast && lst[p] <= lastj) ++p;
            if (p >= lst.size()) continue;
            size_t pick = SIZE_MAX;
            if (useCallerCnt) {
                const uint32_t oc = oldCallerCnt[oldTable[i].begin_rva];
                for (size_t q = p; q < lst.size(); ++q) {
                    if (haveLast && lst[q] <= lastj) continue;
                    const auto nc = newCallerCnt.find(newTable[lst[q]].begin_rva);
                    const uint32_t ncn = (nc == newCallerCnt.end()) ? 0 : nc->second;
                    if (ncn != oc) continue;
                    pick = lst[q];
                    break;
                }
                if (pick == SIZE_MAX) continue;   // 没有数量对得上的候选 -> 弃权
            } else {
                pick = lst[p];
            }
            mapping[i] = static_cast<uint32_t>(pick);
            if (i < conf.size()) conf[i] = 3;
            used[pick] = 1;
            lastj = pick;
            haveLast = true;
            ++added;
        }
    }
    return added;
}

// 内容证据优先于位置插值：插值只填"没人占"的槽，但它看不见 leafMap
// （传播/字符串写的是 leafMap），于是同一条旧函数可能既是 conf=3 的插值、
// 又在 leafMap 里有验证过的地址。这里以后者为准。
size_t ReconcileContentOverFill(const std::vector<PdataSig>& oldTable,
    const std::vector<PdataSig>& newTable,
    std::vector<uint32_t>& mapping,
    std::vector<uint8_t>& conf,
    const std::unordered_map<uint32_t, uint32_t>& leafMap) {
    if (leafMap.empty()) return 0;
    std::unordered_map<uint32_t, size_t> newIdxOfBegin;
    newIdxOfBegin.reserve(newTable.size() * 2);
    for (size_t j = 0; j < newTable.size(); ++j) newIdxOfBegin.emplace(newTable[j].begin_rva, j);
    size_t overridden = 0;
    for (size_t i = 0; i < oldTable.size(); ++i) {
        if (mapping[i] == kUnmatched || i >= conf.size() || conf[i] != 3) continue;
        const auto lk = leafMap.find(oldTable[i].begin_rva);
        if (lk == leafMap.end()) continue;
        const auto nj = newIdxOfBegin.find(lk->second);
        if (nj == newIdxOfBegin.end()) continue;
        if (nj->second == mapping[i]) continue;
        mapping[i] = static_cast<uint32_t>(nj->second);
        // 置信度取 leafMap 的真实来源，不能一律升成"强"。
        // 曾经这里硬编码 1，于是 AOB/vtable 给出的猜测（conf=2，判据不检查函数尺寸）
        // 被洗成强证据——实测 74 条 conf1 错配全是这么来的。
        const auto lcIt = g_leafConf.find(oldTable[i].begin_rva);
        conf[i] = (lcIt != g_leafConf.end() && lcIt->second != 0) ? lcIt->second : 2;
        ++overridden;
    }
    return overridden;
}

// 沿调用图向前传播：用已知函数的 vices（callIndex -> callee）给被调函数定位。
// 多轮迭代：新定位出来的叶子也进入队列，继续展开，直到不再增长。
// 只写 leafMap；每条传播结果都要过 AOB 字节确认（有指纹才验，无指纹放行）。
bool VerifyMappedByAob(const std::vector<uint8_t>& aobData,
    const std::unordered_map<uint32_t, AobInfo>& aobByRva,
    uint32_t oldRva, const uint8_t* newBytes, size_t newAvail);   // 定义在后面

size_t RecoverByCalleePropagation(
    const std::vector<uint32_t>& aobOrder,
    const std::vector<uint32_t>& viceData,
    const std::unordered_map<uint32_t, AobInfo>& aobByRva,
    const std::vector<uint8_t>& aobData,
    const std::vector<PdataSig>& oldTable,
    const std::vector<uint32_t>& mapping,
    const std::vector<PdataSig>& newTable,
    const uint8_t* newBase, uint32_t newImageSize,
    std::unordered_map<uint32_t, uint32_t>& leafMap,
    int maxRounds) {
    if (newBase == nullptr || aobOrder.empty() || viceData.empty()) return 0;

    std::unordered_map<uint32_t, uint32_t> aobIdxOfRva;
    aobIdxOfRva.reserve(aobOrder.size());
    for (uint32_t i = 0; i < aobOrder.size(); ++i) aobIdxOfRva.emplace(aobOrder[i], i);

    std::unordered_map<uint32_t, uint32_t> sizeOfNewRva;
    sizeOfNewRva.reserve(newTable.size());
    for (const PdataSig& e : newTable) sizeOfNewRva.emplace(e.begin_rva, e.size);

    // 只允许「目标本身是 pdata 函数」时继续递归：叶子没有已知边界，
    // 从它继续展开只会放大误差（这也是本阶段只覆盖 pdata 的原因）。
    std::unordered_set<uint32_t> oldPdataBegins;
    oldPdataBegins.reserve(oldTable.size());
    for (const PdataSig& e : oldTable) oldPdataBegins.insert(e.begin_rva);

    std::unordered_set<uint32_t> covered;
    covered.reserve(oldTable.size() + leafMap.size());
    for (size_t i = 0; i < oldTable.size(); ++i) {
        if (mapping[i] != kUnmatched) covered.insert(oldTable[i].begin_rva);
    }
    for (const auto& kv : leafMap) covered.insert(kv.first);

    // 新地址处的 lea 目标序列（取函数地址的边）。与 call 分开记序号：
    // 构建端把 lea 序号写在 callIndex 的最高位（bit31 = 1 表示 lea）。
    std::unordered_map<uint32_t, std::vector<uint32_t>> leasAt;
    const auto leasAtRva = [&](uint32_t rva) -> const std::vector<uint32_t>& {
        auto itl = leasAt.find(rva);
        if (itl != leasAt.end()) return itl->second;
        std::vector<uint32_t> tg;
        const auto itSz = sizeOfNewRva.find(rva);
        uint64_t limit = static_cast<uint64_t>(rva) +
            (itSz != sizeOfNewRva.end() ? itSz->second : 4096u);
        if (limit > newImageSize) limit = newImageSize;
        for (uint64_t va = rva; va + 7 <= limit; ++va) {
            const uint8_t b0 = newBase[va], b1 = newBase[va + 1], b2 = newBase[va + 2];
            if ((b0 != 0x48 && b0 != 0x4C) || b1 != 0x8D || (b2 & 0xC7) != 0x05) continue;
            int32_t disp = 0;
            std::memcpy(&disp, newBase + va + 3, 4);
            const int64_t t = static_cast<int64_t>(va) + 7 + disp;
            if (t <= 0 || t >= static_cast<int64_t>(newImageSize)) continue;
            tg.push_back(static_cast<uint32_t>(t));
        }
        return leasAt.emplace(rva, std::move(tg)).first->second;
    };

    // 新地址处的直接 call 目标序列；有 pdata 长度按真实长度，叶子退回 4KB 窗口。
    std::unordered_map<uint32_t, std::vector<uint32_t>> callsAt;
    const auto callsAtRva = [&](uint32_t rva) -> const std::vector<uint32_t>& {
        auto itc = callsAt.find(rva);
        if (itc != callsAt.end()) return itc->second;
        std::vector<uint32_t> tg;
        const auto itSz = sizeOfNewRva.find(rva);
        uint64_t limit = static_cast<uint64_t>(rva) +
            (itSz != sizeOfNewRva.end() ? itSz->second : 4096u);
        if (limit > newImageSize) limit = newImageSize;
        for (uint64_t va = rva; va + 5 <= limit; ++va) {
            if (newBase[va] != 0xE8) continue;
            int32_t rel = 0;
            std::memcpy(&rel, newBase + va + 1, 4);
            const int64_t t = static_cast<int64_t>(va) + 5 + rel;
            if (t <= 0 || t >= static_cast<int64_t>(newImageSize)) continue;
            tg.push_back(static_cast<uint32_t>(t));
        }
        return callsAt.emplace(rva, std::move(tg)).first->second;
    };

    std::vector<std::pair<uint32_t, uint32_t>> work;   // (旧 RVA, 新 RVA)
    work.reserve(oldTable.size() + leafMap.size());
    for (size_t i = 0; i < oldTable.size(); ++i) {
        if (mapping[i] == kUnmatched) continue;
        work.emplace_back(oldTable[i].begin_rva, newTable[mapping[i]].begin_rva);
    }
    for (const auto& kv : leafMap) work.emplace_back(kv.first, kv.second);

    std::unordered_set<uint32_t> expanded;
    size_t total = 0;
    for (int round = 0; round < maxRounds && !work.empty(); ++round) {
        std::vector<std::pair<uint32_t, uint32_t>> next;
        size_t added = 0;
        for (const auto& pr : work) {
            if (!expanded.insert(pr.first).second) continue;
            const auto ai = aobIdxOfRva.find(pr.first);
            if (ai == aobIdxOfRva.end() || ai->second >= aobOrder.size()) continue;
            const AobInfo& info = aobByRva.at(pr.first);
            if (info.viceCount == 0) continue;
            const std::vector<uint32_t>& tg = callsAtRva(pr.second);
            const std::vector<uint32_t>& lg = leasAtRva(pr.second);
            if (tg.empty() && lg.empty()) continue;
            for (uint32_t v = 0; v < info.viceCount; ++v) {
                const uint32_t b = info.viceOffset + v * 2;
                if (static_cast<size_t>(b) + 1 >= viceData.size()) break;
                const uint32_t raw = viceData[b];
                const uint32_t calleeIdx = viceData[b + 1];
                const bool isLea = (raw & 0x80000000u) != 0;
                const uint32_t callIndex = raw & 0x7FFFFFFFu;
                const std::vector<uint32_t>& cur = isLea ? lg : tg;
                if (callIndex == 0 || callIndex > cur.size()) continue;
                if (calleeIdx >= aobOrder.size()) continue;
                const uint32_t oldCallee = aobOrder[calleeIdx];
                if (covered.count(oldCallee)) continue;
                const uint32_t t = cur[callIndex - 1];
                if (t >= newImageSize) continue;
                if (!VerifyMappedByAob(aobData, aobByRva, oldCallee,
                        newBase + t, newImageSize - t)) {
                    continue;
                }
                if (leafMap.emplace(oldCallee, t).second) {
                    g_leafConf.emplace(oldCallee, 1);      // 调用关系 -> 强
                    covered.insert(oldCallee);
                    // 只有 pdata 函数才继续往下递归
                    if (oldPdataBegins.count(oldCallee) != 0) {
                        next.emplace_back(oldCallee, t);
                    }
                    ++added;
                    ++total;
                }
            }
        }
        if (added != 0) {
            Logger::Log("SymbolMatch: callee propagation round %d +%zu", round + 1, added);
        } else {
            break;
        }
        work.swap(next);
    }
    return total;
}

// 分块函数：.pdata 一个条目 != 一个函数。带 UNW_FLAG_CHAININFO 的后续分块，
// 其 UNWIND_INFO 尾部内嵌 RUNTIME_FUNCTION，指向同函数的前一段，最终回到主入口。
// 运行时直接读 newBase 的 RUNTIME_FUNCTION 表，不需要 sidecar 额外存 unwind RVA。
// 实测 GameCore：59,083 个 pdata 条目里 27,001 个带 CHAININFO，折叠后 32,082 个函数。
constexpr uint8_t kUnwFlagChainInfo = 0x4;

// 字符串反查的最短长度。符号侧 strRefs 的来源数据最短只到 5 字符，
// 所以取 3 与取 5 等价；真正的意义是把过去写死的 8 降下来。
constexpr size_t kMinStrLen = 3;

static uint32_t ChainPrimaryRva(const uint8_t* newBase, uint32_t newImageSize,
    uint32_t beginRva) {
    if (newBase == nullptr) return beginRva;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(newBase);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return beginRva;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(newBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return beginRva;
    const IMAGE_DATA_DIRECTORY& exc =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exc.VirtualAddress == 0 || exc.Size < sizeof(RUNTIME_FUNCTION)) return beginRva;
    if (static_cast<uint64_t>(exc.VirtualAddress) + exc.Size > newImageSize) return beginRva;
    const size_t count = exc.Size / sizeof(RUNTIME_FUNCTION);
    const uint8_t* tab = newBase + exc.VirtualAddress;

    const auto unwindOf = [&](uint32_t begin) -> uint32_t {
        size_t lo = 0, hi = count;
        while (lo < hi) {
            const size_t mid = lo + (hi - lo) / 2;
            RUNTIME_FUNCTION rf{};
            std::memcpy(&rf, tab + mid * sizeof(RUNTIME_FUNCTION), sizeof(rf));
            if (rf.BeginAddress < begin) lo = mid + 1;
            else if (rf.BeginAddress > begin) hi = mid;
            else return RuntimeFunctionUnwindRva(rf);
        }
        return 0;
    };

    for (int depth = 0; depth < 8; ++depth) {
        const uint32_t u = unwindOf(beginRva);
        if (u == 0 || static_cast<uint64_t>(u) + 4 > newImageSize) return beginRva;
        const uint8_t* unwind = newBase + u;
        if ((static_cast<uint8_t>(unwind[0] >> 3) & kUnwFlagChainInfo) == 0) return beginRva;
        const uint8_t codes = unwind[2];
        const uint32_t off = u + 4u + 2u * codes + ((codes & 1u) ? 2u : 0u);
        if (static_cast<uint64_t>(off) + sizeof(RUNTIME_FUNCTION) > newImageSize) return beginRva;
        RUNTIME_FUNCTION rf{};
        std::memcpy(&rf, newBase + off, sizeof(rf));
        if (rf.BeginAddress == 0 || rf.BeginAddress == beginRva) return beginRva;
        beginRva = rf.BeginAddress;
    }
    return beginRva;
}

// 把 rip 引用位置回退到它所属的函数起点。
// 1) 落在某个 pdata 区间内 -> 沿 unwind 链回溯到函数主入口（不能用分块起点）
// 2) 否则向前扫连续 CC/90 填充 -> 填充之后即起点
// 3) 兜底 -> site 之前最近的 pdata begin
static uint32_t FindHostBegin(uint32_t site, const std::vector<PdataSig>& newTable,
    const uint8_t* newBase, uint32_t newImageSize, uint32_t textRva) {
    const auto it = std::upper_bound(newTable.begin(), newTable.end(), site,
        [](uint32_t v, const PdataSig& e) { return v < e.begin_rva; });
    if (it != newTable.begin()) {
        const PdataSig& e = *(it - 1);
        if (static_cast<uint64_t>(e.begin_rva) + e.size > site) {
            return ChainPrimaryRva(newBase, newImageSize, e.begin_rva);
        }
    }
    const uint8_t* tx = (newBase != nullptr) ? (newBase + textRva) : nullptr;
    if (tx != nullptr && site >= textRva) {
        const size_t off = static_cast<size_t>(site - textRva);
        if (off < newImageSize) {
            const size_t lo = off > 512 ? off - 512 : 0;
            size_t p = off;
            while (p > lo + 1) {
                --p;
                const bool cur = (tx[p] == 0xCC || tx[p] == 0x90);
                const bool prev = (tx[p - 1] == 0xCC || tx[p - 1] == 0x90);
                if (cur && prev) {
                    size_t q = p;
                    while (q > lo && (tx[q] == 0xCC || tx[q] == 0x90)) --q;
                    return textRva + static_cast<uint32_t>(q + 1);
                }
            }
        }
    }
    if (it != newTable.begin()) return (it - 1)->begin_rva;
    return site;
}

// 字符串反查 + 函数体 AOB 验证：解决"短函数无法被 AOB 搜索"的一类。
//
// 动机：很多函数（模板实例的 GetTypeName 之类）只有 8-16 字节，机器码在通配地址后
// 完全同构，最长连续必配段不到 8 字节 —— AOB 搜索没有种子，直接跳过。但它们的身份
// 藏在"引用了哪个字符串"里（如 "EFFECT_ADJUST_PLAYER_ERA_SCORE"）。
//
// 做法：先用旧函数引用的字符串在新 .rdata 里找到同名串，再反查所有 lea/mov rip
// 引用它的位置作为候选，最后用旧函数的 AOB（body+mask，长度 min(len,64)）逐字节
// 验证候选。长度短时 AOB 就是整函数，验证等价于"内容+长度"双匹配。
//
// 实测（GameCore 旧 0x667C6F5B -> 新 0x6AF3BCB5）：未匹配 9,728 个里找回 1,314 个
// （GameEffects 1,212），全部唯一命中，没有多候选。
// 构建机路径里的 hash 段每个版本都变（G:\BuildAgent\work\<hash>\...）。
// 规范化成 \work\H\ 再比，否则这类字符串永远查不到，证据白丢。
// 与 tools/matchmode.cpp 里的 NormBuildPath 必须保持一字不差。
static std::string NormBuildPath(const std::string& s) {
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
}

size_t ResolveLeavesByStrings(
    const std::vector<PdataSig>& oldTable,
    std::vector<uint32_t>& mapping,
    const std::vector<PdataSig>& newTable,
    const uint8_t* newBase, uint32_t newImageSize,
    std::unordered_map<uint32_t, uint32_t>& leafMap) {
    if (newBase == nullptr || newImageSize < 0x200 || g_symbols.empty() || g_stringOffsets.empty()) {
        return 0;
    }
    // 已匹配集合（按 old_rva）
    std::unordered_set<uint32_t> done;
    done.reserve(mapping.size());
    for (size_t i = 0; i < oldTable.size(); ++i) {
        if (mapping[i] != kUnmatched) done.insert(oldTable[i].begin_rva);
    }

    // 定位 .rdata / .text 段
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(newBase);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(newBase + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    const IMAGE_SECTION_HEADER* rdata = nullptr;
    const IMAGE_SECTION_HEADER* text = nullptr;
    for (size_t i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::memcmp(sec[i].Name, ".rdata", 6) == 0) rdata = &sec[i];
        else if (std::memcmp(sec[i].Name, ".text", 5) == 0) text = &sec[i];
    }
    if (rdata == nullptr || text == nullptr) return 0;
    const uint8_t* rd = newBase + rdata->VirtualAddress;
    const size_t rdSize = rdata->Misc.VirtualSize < rdata->SizeOfRawData
        ? rdata->Misc.VirtualSize : rdata->SizeOfRawData;
    const uint8_t* tx = newBase + text->VirtualAddress;
    const size_t txSize = text->Misc.VirtualSize < text->SizeOfRawData
        ? text->Misc.VirtualSize : text->SizeOfRawData;
    if (rdSize == 0 || txSize == 0) return 0;

    // 1) .rdata 字符串：FNV-1a 哈希 -> 字符串 RVA 列表
    const auto fnv = [](const uint8_t* p, size_t n) {
        uint64_t h = 1469598103934665603ull;
        for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 1099511628211ull; }
        return h;
    };
    std::unordered_map<uint64_t, std::vector<uint32_t>> strAt;
    strAt.reserve(1 << 14);
    size_t i = 0;
    while (i < rdSize) {
        const uint8_t c = rd[i];
        if (c >= 0x20 && c < 0x7F) {
            size_t k = i;
            while (k < rdSize && rd[k] >= 0x20 && rd[k] < 0x7F) ++k;
            if (k - i >= kMinStrLen && k < rdSize && rd[k] == 0) {
                const std::string cand = NormBuildPath(std::string(
                    reinterpret_cast<const char*>(rd + i), k - i));
                strAt[fnv(reinterpret_cast<const uint8_t*>(cand.data()), cand.size())].push_back(
                    rdata->VirtualAddress + static_cast<uint32_t>(i));
            }
            i = k;
        } else {
            ++i;
        }
    }
    if (strAt.empty()) return 0;

    // 2) .text 里的 rip 相对数据引用：目标 RVA -> 指令 RVA 列表
    //
    // 必须用真正的指令解码，不能按固定字节模式匹配。早先只认
    // "REX.W + (8D|8B) + ModRM(mod=00,rm=101)"，也就是 lea/mov reg,[rip+disp32]；
    // 但常量表（字符集、查表、掩码）通常用 SSE 载入，编码是 0F 28 05 / 66 0F 6F 05
    // 这类，首字节根本不是 48/4C，于是被整批漏掉——后果是"这段文本只被一个函数引用"
    // 的假唯一，字符串反查会把多个旧函数全映射到同一个宿主。
    // 实测一条 base62 字符表：旧扫描器只找到 1 个引用（lea），真实有 3 个
    // （另两个是 movaps），交集因此从 3 塌成 1。
    //
    // RIP 相对 = ModRM mod==00 且 rm==101 且**没有 SIB**；有 SIB 时 base==101 表示
    // 无基址绝对寻址，不是 RIP 相对。
    std::unordered_map<uint32_t, std::vector<uint32_t>> refs;
    refs.reserve(1 << 15);
    {
        const uint32_t textVa = static_cast<uint32_t>(text->VirtualAddress);
        size_t off = 0;
        while (off + 16 <= txSize) {                 // hde64 最多读 15 字节，留边界
            hde64s hs;
            const unsigned int len = hde64_disasm(tx + off, &hs);
            if (len == 0 || (hs.flags & F_ERROR) || off + len > txSize) { ++off; continue; }
            if ((hs.flags & F_DISP32) && hs.modrm_mod == 0 &&
                !(hs.flags & F_SIB) && hs.modrm_rm == 5) {
                size_t immBytes = 0;
                if (hs.flags & F_IMM64) immBytes = 8;
                else if (hs.flags & F_IMM32) immBytes = 4;
                else if (hs.flags & F_IMM16) immBytes = 2;
                else if (hs.flags & F_IMM8) immBytes = 1;
                if (static_cast<size_t>(len) >= immBytes + 4) {
                    const size_t dispOff = static_cast<size_t>(len) - immBytes - 4;
                    int32_t disp = 0;
                    std::memcpy(&disp, tx + off + dispOff, 4);
                    const uint32_t siteRva = textVa + static_cast<uint32_t>(off);
                    const uint32_t tgtRva = siteRva + len + static_cast<uint32_t>(disp);
                    refs[tgtRva].push_back(siteRva);
                }
            }
            off += len;
        }
    }
    if (refs.empty()) return 0;

    // 3) 逐个未匹配符号：字符串 -> 候选 -> AOB 验证
    size_t hit = 0;
    for (const Symbol& sym : g_symbols) {
        if (sym.kind != 0 || sym.strRefCount == 0) continue;
        if (done.count(sym.old_rva) != 0 || leafMap.count(sym.old_rva) != 0) continue;
        // AOB 指纹改成"有就用、没有也能走"：交集唯一本身已经是强证据，
        // 之前没有 AOB 就整条丢弃，白丢了最有把握的那批。
        const uint8_t* body = nullptr;
        const uint8_t* mask = nullptr;
        size_t bodySize = 0;
        const auto ait = g_aobByRva.find(sym.old_rva);
        if (ait != g_aobByRva.end()) {
            const AobInfo& info = ait->second;
            const size_t span = static_cast<size_t>(info.bodySize) * 2;
            if (info.bodySize >= 4 && info.dataOffset + span <= g_aobData.size()) {
                body = g_aobData.data() + info.dataOffset;
                mask = body + info.bodySize;
                bodySize = info.bodySize;
            }
        }

        // 每条字符串 -> 引用它的宿主函数集合；跨字符串取【交集】。
        // 语义：函数的真身必然引用它的全部字符串，所以真身落在交集里。
        // 并集是错的 —— 'Target'/'Amount' 这类通用属性名被几百个函数引用，
        // 一并集就把候选炸成多命中，AOB 也救不回来（实测 62 字节掩码前缀能在
        // 7 个地址上通过验证）。
        std::unordered_set<uint32_t> hosts, cur;
        std::vector<std::unordered_set<uint32_t>> perStr;   // 每条字符串各自的宿主集合（投票用）
        bool firstStr = true;
        const uint32_t textRva = static_cast<uint32_t>(text->VirtualAddress);
        for (uint32_t r = 0; r < sym.strRefCount; ++r) {
            const uint32_t si = g_strRefData[sym.strRefOff + r];
            if (si >= g_stringOffsets.size()) continue;
            const std::string str(g_stringArena.data() + g_stringOffsets[si]);
            if (str.size() < kMinStrLen) continue;
            const std::string ns = NormBuildPath(str);
            const auto sit = strAt.find(fnv(reinterpret_cast<const uint8_t*>(ns.data()), ns.size()));
            if (sit == strAt.end()) continue;
            cur.clear();
            for (uint32_t srva : sit->second) {
                const auto rit = refs.find(srva);
                if (rit == refs.end()) continue;
                for (uint32_t site : rit->second) {
                    // 宿主：落在 pdata 内就沿 unwind 链回溯主入口；否则是叶子，
                    // 站点自身与填充分界都作为可能起点。
                    const auto pit = std::upper_bound(newTable.begin(), newTable.end(), site,
                        [](uint32_t v, const PdataSig& e) { return v < e.begin_rva; });
                    bool inPd = false;
                    if (pit != newTable.begin()) {
                        const PdataSig& pe = *(pit - 1);
                        if (static_cast<uint64_t>(pe.begin_rva) + pe.size > site) {
                            cur.insert(ChainPrimaryRva(newBase, newImageSize, pe.begin_rva));
                            inPd = true;
                        }
                    }
                    if (!inPd) {
                        cur.insert(site);
                        const uint32_t hb = FindHostBegin(site, newTable, newBase,
                            newImageSize, textRva);
                        if (hb != site) cur.insert(hb);
                    }
                }
            }
            if (cur.empty()) continue;        // 该串无直接引用，不构成约束
            perStr.push_back(cur);
            if (firstStr) {
                hosts = cur;
                firstStr = false;
            } else {
                for (auto it2 = hosts.begin(); it2 != hosts.end();) {
                    if (cur.count(*it2) == 0) it2 = hosts.erase(it2);
                    else ++it2;
                }
            }
            if (hosts.empty()) break;
        }
        if (firstStr || hosts.empty()) continue;

        const auto verifyAt = [&](uint32_t site) -> bool {
            if (body == nullptr) return true;      // 无指纹：不做字节确认
            if (static_cast<uint64_t>(site) + bodySize > newImageSize) return false;
            const uint8_t* p = newBase + site;
            for (size_t k = 0; k < bodySize; ++k) {
                if (mask[k] == 0xFF && p[k] != body[k]) return false;
            }
            return true;
        };
        uint32_t only = 0;
        size_t okCount = 0;
        if (!hosts.empty()) {
            // 交集唯一 -> 直接采纳：字符串交集是强证据，AOB（中）不能反过来否决它
            // （AOB 掩码对跳转表/数据引用会通配不全，假阴性不罕见）。
            // 交集多条 -> 才用 AOB 筛。
            if (hosts.size() == 1) {
                only = *hosts.begin();
                ++okCount;
            } else {
                for (uint32_t h : hosts) {
                    if (!verifyAt(h)) continue;
                    only = h; ++okCount;
                    if (okCount > 1) break;
                }
            }
            if (okCount != 1) continue;
        } else {
            // 交集为空时不再直接放弃：某条字符串可能只是被改写过，不该否决整条证据链。
            // 退而看"被多数字符串共同支持"的宿主，要求 >=2 票且 >= 2/3 的支持率，
            // 并且**必须**有 AOB 字节确认——这一档比交集唯一弱，不能再省掉验证。
            std::unordered_map<uint32_t, int> votes;
            for (const auto& st : perStr) for (uint32_t h : st) ++votes[h];
            int best = 0;
            size_t bestCount = 0;
            for (const auto& kv : votes) {
                if (kv.second > best) { best = kv.second; only = kv.first; bestCount = 1; }
                else if (kv.second == best && kv.first != only) ++bestCount;
            }
            if (bestCount != 1 || best < 2) continue;
            if (static_cast<size_t>(best) * 3 < perStr.size() * 2) continue;
            if (body == nullptr || !verifyAt(only)) continue;
        }
        leafMap[sym.old_rva] = only;
        g_leafConf.emplace(sym.old_rva, 1);                // 字符串 -> 强
        ++hit;
    }
    return hit;
}

// 叶子函数 AOB 匹配：对 old_rva 不在 pdata 里的叶子符号（gap），在前后最近已匹配 pdata
// 函数划定的 new RVA 区间内用归一化字节（body+mask）做唯一 AOB 搜索。
// 返回 old_rva -> new_rva 映射（命中为叶子函数入口 RVA）。
std::unordered_map<uint32_t, uint32_t> BuildLeafMap(
    const std::vector<PdataSig>& oldTable,
    const std::vector<uint32_t>& mapping,
    const std::vector<PdataSig>& newTable,
    const uint8_t* newBase,
    uint32_t newImageSize) {
    std::unordered_map<uint32_t, uint32_t> leafMap;
    const size_t n = oldTable.size();
    const size_t m = newTable.size();
    if (m == 0) return leafMap;

    // 已匹配 old 索引（oldTable 按 begin_rva 升序，故该列表也按 begin_rva 升序）
    std::vector<size_t> matchedOld;
    matchedOld.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        if (mapping[i] != kUnmatched) matchedOld.push_back(i);
    }

    // 占位：new 侧已经被映射/恢复占住的函数起点不能再给别人。
    std::unordered_set<uint32_t> claimed;
    for (size_t i = 0; i < n; ++i) {
        if (mapping[i] != kUnmatched && mapping[i] < newTable.size())
            claimed.insert(newTable[mapping[i]].begin_rva);
    }
    // 填充边界：滑窗反推出来的起点必须像个真正的函数起点——前一字节是
    // int3(0xCC)/nop(0x90) 填充，或者它本身就是某个 pdata 条目起点。
    // 没有这道检验，窗口会在别的函数体内部命中，反推出的"起点"落在函数中段。
    auto isPlausibleStart = [&](uint32_t rva) -> bool {
        if (rva == 0 || rva >= newImageSize) return false;
        const uint8_t prev = newBase[rva - 1];
        if (prev == 0xCC || prev == 0x90) return true;
        const auto it2 = std::lower_bound(newTable.begin(), newTable.end(), rva,
            [](const PdataSig& e, uint32_t v) { return e.begin_rva < v; });
        return it2 != newTable.end() && it2->begin_rva == rva;
    };

    // ---- 单趟扫描：把「每个条目扫一遍全映像」改成「扫一遍映像，查所有条目」----
    // 原实现是 O(条目数 × 映像大小)：每个待匹配函数都在 57MB 里 memchr 找自己的种子，
    // 实测 46k 条目里约 1.4 万个真正开扫，耗时 124 秒（占总匹配时间的 98%）。
    // 现在改成：先把所有条目的种子（前 8 字节）建成索引，然后滑窗扫一遍映像，
    // 每 8 字节查一次索引。复杂度 O(映像大小 + 命中数)，实测降到秒级。
    struct Pending {
        uint32_t rva = 0;
        const AobInfo* info = nullptr;
        const uint8_t* body = nullptr;
        const uint8_t* mask = nullptr;
        uint32_t seedStart = 0;
        uint32_t useSeed = 0;
        uint32_t hits = 0;
        uint32_t foundRva = 0;
    };
    std::vector<Pending> pending;
    pending.reserve(g_aobByRva.size());
    std::vector<Pending> shortPending;   // 6~7 字节种子的条目：走逐条目扫描旁路
    std::unordered_multimap<uint64_t, uint32_t> seedIndex;

    for (const auto& kv : g_aobByRva) {
        const uint32_t rva = kv.first;
        const AobInfo& info = kv.second;
        const size_t span = static_cast<size_t>(info.bodySize) * 2;
        if (info.bodySize == 0 || info.dataOffset + span > g_aobData.size()) continue;
        // 已在 pdata 阶段匹配过的直接跳过（避免覆盖可信结果）
        {
            const auto itIdx = std::lower_bound(oldTable.begin(), oldTable.end(), rva,
                [](const PdataSig& e, uint32_t v) { return e.begin_rva < v; });
            if (itIdx != oldTable.end() && itIdx->begin_rva == rva) {
                const size_t oi = static_cast<size_t>(itIdx - oldTable.begin());
                if (oi < mapping.size() && mapping[oi] != kUnmatched) continue;
            }
        }
        const uint8_t* body = g_aobData.data() + info.dataOffset;
        const uint8_t* mask = body + info.bodySize;
        size_t seedStart = 0, seedLen = 0;
        for (size_t i = 0; i < info.bodySize;) {
            if (mask[i]) {
                size_t j = i;
                while (j < info.bodySize && mask[j]) ++j;
                if (j - i > seedLen) { seedStart = i; seedLen = j - i; }
                i = j;
            } else {
                ++i;
            }
        }
        // 原先要求 >= 8 字节连续必配段。但编译器生成的动态初始化器
        // (??__E...) 形态固定为 lea/call/mov 三段，每段前 2~3 字节固定、后 4 字节
        // 全是 RIP 相对 disp32，最长必配段只有 7 字节，被这条阈值整体挡在外面
        // （实测 GameCore 的 ms_DefaultManager / ms_DefaultTypedManager 都是 7）。
        // 放宽到 6：唯一性仍由『恰好 1 处命中』把关，短种子只会让歧义样本被拒，
        // 不会引入错配。
        if (seedLen < 6) continue;

        Pending pd;
        pd.rva = rva;
        pd.info = &info;
        pd.body = body;
        pd.mask = mask;
        pd.seedStart = static_cast<uint32_t>(seedStart);
        pd.useSeed = static_cast<uint32_t>(seedLen < 16 ? seedLen : 16);
        if (seedLen >= 8) {
            uint64_t key = 0;
            std::memcpy(&key, body + seedStart, 8);
            pending.push_back(pd);
            seedIndex.emplace(key, static_cast<uint32_t>(pending.size() - 1));
        } else {
            // 6~7 字节的短种子进不了 8 字节索引（键会带一个通配零字节，永不匹配）。
            // 这类条目很少，单独用逐条目 memchr 处理，快路径完全不受影响。
            shortPending.push_back(pd);
        }
    }

    size_t recovered = 0;
    if (!pending.empty()) {
        const uint8_t* textLo = newBase;
        const uint8_t* textHi = newBase + newImageSize;
        for (const uint8_t* p = textLo; p + 8 <= textHi; ++p) {
            uint64_t key = 0;
            std::memcpy(&key, p, 8);
            const auto range = seedIndex.equal_range(key);
            if (range.first == range.second) continue;
            for (auto it = range.first; it != range.second; ++it) {
                Pending& pd = pending[it->second];
                if (pd.hits > 1) continue;
                const uint8_t* seedPos = p;
                if (pd.useSeed > 8) {
                    if (seedPos + pd.useSeed > textHi) continue;
                    // seedPos 指向种子起点：续比的部分两边都要 +8（原实现漏了，seedLen>8 必失败）
                    if (std::memcmp(seedPos + 8, pd.body + pd.seedStart + 8, pd.useSeed - 8) != 0) continue;
                }
                const uint8_t* cand = seedPos - pd.seedStart;
                if (cand < textLo || static_cast<size_t>(textHi - cand) < pd.info->bodySize) continue;
                bool match = true;
                for (size_t k = 0; k < pd.info->bodySize; ++k) {
                    if (pd.mask[k] && cand[k] != pd.body[k]) { match = false; break; }
                }
                if (!match) continue;
                const int64_t st = static_cast<int64_t>(cand - newBase)
                                  - static_cast<int64_t>(pd.info->windowOffset);
                if (st < 0) continue;
                pd.foundRva = static_cast<uint32_t>(st);
                ++pd.hits;
            }
        }
    }

    // 短种子旁路：条目数量少，逐条目 memchr 扫描即可（代价可忽略）。
    if (!shortPending.empty()) {
        const uint8_t* textLo = newBase;
        const uint8_t* textHi = newBase + newImageSize;
        for (Pending& pd : shortPending) {
            const uint8_t* seed = pd.body + pd.seedStart;
            const uint8_t* p = textLo;
            while (p + pd.useSeed <= textHi) {
                p = static_cast<const uint8_t*>(
                    std::memchr(p, seed[0], static_cast<size_t>(textHi - p - pd.useSeed + 1)));
                if (p == nullptr) break;
                if (std::memcmp(p, seed, pd.useSeed) == 0) {
                    const uint8_t* cand = p - pd.seedStart;
                    if (cand >= textLo && static_cast<size_t>(textHi - cand) >= pd.info->bodySize) {
                        bool match = true;
                        for (size_t k = 0; k < pd.info->bodySize; ++k) {
                            if (pd.mask[k] && cand[k] != pd.body[k]) { match = false; break; }
                        }
                        if (match) {
                            const int64_t st = static_cast<int64_t>(cand - newBase)
                                              - static_cast<int64_t>(pd.info->windowOffset);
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
    }

    for (const Pending& pd : pending) {
        if (pd.hits != 1) continue;
        const uint32_t foundRva = pd.foundRva;
        if (claimed.count(foundRva)) continue;
        if (pd.info->windowOffset != 0 && !isPlausibleStart(foundRva)) continue;
        if (!leafMap.emplace(pd.rva, foundRva).second) continue;
        g_leafConf.emplace(pd.rva, 2);   // 叶子 AOB 扫描 -> 中
        claimed.insert(foundRva);
        ++recovered;
    }
    // 短种子条目同规则参与最终筛选。
    for (const Pending& pd : shortPending) {
        if (pd.hits != 1) continue;
        const uint32_t foundRva = pd.foundRva;
        if (claimed.count(foundRva)) continue;
        if (pd.info->windowOffset != 0 && !isPlausibleStart(foundRva)) continue;
        if (!leafMap.emplace(pd.rva, foundRva).second) continue;
        g_leafConf.emplace(pd.rva, 2);   // 叶子 AOB 扫描 -> 中
        claimed.insert(foundRva);
        ++recovered;
    }

    if (recovered != 0) {
        Logger::Log("SymbolMatch: leaf AOB recovery matched %zu", recovered);
    }
    return leafMap;
}

// 用符号库里的函数体 AOB 指纹确认"这个新地址确实是那个旧函数"。
// 只覆盖容器记录的前 min(函数长度,64) 字节，mask=0xFF 的字节必须一致。
// 用途：给仅靠 pdata 推断出来的映射加一道字节确认，挡住"顺序错位恰好撞上同签名"的误配。
// 返回：true=通过或没有指纹可验（放行）；false=明确不符（应拒绝该映射）。
bool VerifyMappedByAob(const std::vector<uint8_t>& aobData,
    const std::unordered_map<uint32_t, AobInfo>& aobByRva,
    uint32_t oldRva, const uint8_t* newBytes, size_t newAvail) {
    const auto it = aobByRva.find(oldRva);
    if (it == aobByRva.end()) return true;          // 无指纹：无法验证，放行（保持旧行为）
    const AobInfo& info = it->second;
    const size_t span = static_cast<size_t>(info.bodySize) * 2;
    if (info.bodySize == 0 || info.dataOffset + span > aobData.size()) return true;
    // 滑窗条目：AOB 不是从函数头取的，验证窗口也要跟着挪到同一偏移。
    if (info.windowOffset != 0) {
        if (newAvail <= info.windowOffset) return false;
        newBytes += info.windowOffset;
        newAvail -= info.windowOffset;
    }
    if (!newBytes || newAvail < info.bodySize) return false;
    const uint8_t* body = aobData.data() + info.dataOffset;
    const uint8_t* mask = body + info.bodySize;
    // 验证窗口：优先生成端算出的"最短唯一前缀长度"（每个函数各自最优——
    // 简单函数 8 字节就够，复杂的才需要 20+）；生成端没算出（旧容器/短函数）时
    // 回退到 kFallbackVerifyBytes。
    // 实测（DX11 旧->新，正样本 2000 / 负样本 1500）：8B 误接受 1.13%，12B 0.53%，
    // 17B 0.20%；而比满 64B 会把正确通过率从 99.8% 拖到 98.2%（后半段跨版本易变）。
    // 注意上限也是 12：uniqLen 是"搜索/定位"用的长度（中位 22），比它反而会把
    // 跨版本里函数体中段的正常改动当成不匹配。验证要的是"够独特且够稳"，取两者较小。
    constexpr size_t kMaxVerifyBytes = 12;
    size_t want = info.uniqLen ? static_cast<size_t>(info.uniqLen) : kMaxVerifyBytes;
    if (want > kMaxVerifyBytes) want = kMaxVerifyBytes;
    if (want > info.bodySize) want = info.bodySize;
    const size_t n = want;
    for (size_t i = 0; i < n; ++i) {
        if (mask[i] == 0xFF && newBytes[i] != body[i]) return false;
    }
    return true;
}

// 在函数体内找第 n 条直接 call rel32（E8），返回其目标 VA。
static bool FindNthCallIn(const uint8_t* text, size_t textSize, uintptr_t textVa,
    uintptr_t begin, uintptr_t end, uint32_t n, uintptr_t* target) {
    if (n == 0) return false;
    uintptr_t va = begin;
    uint32_t seen = 0;
    while (va + 5 <= end) {
        const size_t off = static_cast<size_t>(va - textVa);
        if (off + 5 > textSize) break;
        if (text[off] == 0xE8) {
            int32_t rel = 0;
            std::memcpy(&rel, text + off + 1, 4);
            const uintptr_t tgt = va + 5 + static_cast<intptr_t>(rel);
            if (++seen == n) { *target = tgt; return true; }
        }
        ++va;
    }
    return false;
}

// 在某个地址处按 AOB 的 mask 比对（不看长度差，比对 bodySize 个字节）。
// 在函数体内找第 n 条 lea r64,[rip+disp32]（与构建端同口径：
// 48/4C 前缀 + 8D + ModRM(mod=00, rm=101)）。序号 1 起。
static bool FindNthLeaIn(const uint8_t* text, size_t textSize, uintptr_t textVa,
    uintptr_t begin, uintptr_t end, uint32_t n, uintptr_t* target) {
    if (n == 0) return false;
    uint32_t seen = 0;
    for (uintptr_t va = begin; va + 7 <= end; ++va) {
        const size_t off = static_cast<size_t>(va - textVa);
        if (off + 7 > textSize) break;
        if ((text[off] != 0x48 && text[off] != 0x4C) || text[off + 1] != 0x8D ||
            (text[off + 2] & 0xC7) != 0x05) continue;
        int32_t disp = 0;
        std::memcpy(&disp, text + off + 3, 4);
        const uintptr_t tgt = va + 7 + static_cast<intptr_t>(disp);
        if (++seen == n) { *target = tgt; return true; }
    }
    return false;
}

static bool BytesMatchMask(const uint8_t* text, size_t textSize, uintptr_t textVa,
    uintptr_t targetVa, const uint8_t* body, const uint8_t* mask, size_t n) {
    if (targetVa < textVa) return false;
    const size_t off = static_cast<size_t>(targetVa - textVa);
    if (off + n > textSize) return false;
    for (size_t i = 0; i < n; ++i) {
        if (mask[i] == 0xFF && text[off + i] != body[i]) return false;
    }
    return true;
}

// 兜底：扫窗口内所有直接 call，任一目标处按 mask 匹配即算满足。
// callIndex 会因编译优化漂移（实测不加兜底误撤 4.4%，加了 0.3%）。
static bool FindAnyCallMatchingIn(const uint8_t* text, size_t textSize, uintptr_t textVa,
    uintptr_t begin, uintptr_t end, const uint8_t* body, const uint8_t* mask, size_t n) {
    uintptr_t va = begin;
    while (va + 5 <= end) {
        const size_t off = static_cast<size_t>(va - textVa);
        if (off + 5 > textSize) break;
        if (text[off] == 0xE8) {
            int32_t rel = 0;
            std::memcpy(&rel, text + off + 1, 4);
            const uintptr_t tgt = va + 5 + static_cast<intptr_t>(rel);
            if (BytesMatchMask(text, textSize, textVa, tgt, body, mask, n)) return true;
        }
        ++va;
    }
    return false;
}

// vice 校验：对已映射的旧条目，检查它记录的 (callIndex, callee) 关系在候选体内是否成立。
// 不成立就撤销映射（fail-closed）。用于挡住"顺序错位撞上同签名"这类误配，
// 主要覆盖没有 prolog、字节前缀又撞车的 thunk。
// 返回被撤销的条数。
size_t VerifyVices(const std::vector<uint32_t>& aobOrder,
    const std::vector<uint32_t>& viceData,
    const std::unordered_map<uint32_t, AobInfo>& aobByRva,
    const std::vector<uint8_t>& aobData,
    const std::vector<PdataSig>& oldTable,
    std::vector<uint32_t>& mapping,
    const std::vector<PdataSig>& newTable,
    const uint8_t* newBase, uint32_t newImageSize,
    const std::vector<uint8_t>* conf,
    uint8_t minConfToReject) {
    if (newBase == nullptr || aobOrder.empty()) return 0;
    const uintptr_t base = reinterpret_cast<uintptr_t>(newBase);
    size_t rejected = 0;
    for (size_t oi = 0; oi < oldTable.size(); ++oi) {
        if (mapping[oi] == kUnmatched || mapping[oi] >= newTable.size()) continue;
        // 强置信度不撤销：vice 只否决弱证据（插值 / 单点 AOB）
        if (conf != nullptr && oi < conf->size() && (*conf)[oi] < minConfToReject) continue;
        const auto it = aobByRva.find(oldTable[oi].begin_rva);
        if (it == aobByRva.end() || it->second.viceCount == 0) continue;
        const AobInfo& info = it->second;
        const PdataSig& ne = newTable[mapping[oi]];
        const uintptr_t begin = base + ne.begin_rva;
        uintptr_t end = begin + ne.size;
        if (end > base + newImageSize) end = base + newImageSize;
        bool allOk = true;
        for (uint32_t v = 0; v < info.viceCount; ++v) {
            // 注意：这里曾经把变量命名成 base，遮蔽了外层的映像基址 base，
            // 导致后面 FindNthCallIn / BytesMatchMask / FindAnyCallMatchingIn 收到的是
            // "在 viceData 里的下标"而不是基址（va - textVa 全错），校验几乎必然失败——
            // 实盘表现为撤掉 42,384 / 46,821 条映射，最终 matched 从 46,119 塌到 3,792。
            const uint32_t vOff = info.viceOffset + v * 2;
            if (vOff + 1 >= viceData.size()) { allOk = false; break; }
            const uint32_t rawVice = viceData[vOff];
            const bool isLea = (rawVice & 0x80000000u) != 0;
            const uint32_t callIndex = rawVice & 0x7FFFFFFFu;
            const uint32_t calleeIdx = viceData[vOff + 1];
            if (calleeIdx >= aobOrder.size()) { allOk = false; break; }
            const auto cit = aobByRva.find(aobOrder[calleeIdx]);
            if (cit == aobByRva.end()) continue;   // callee 无 AOB -> 跳过这条约束
            const AobInfo& ci = cit->second;
            const size_t span = static_cast<size_t>(ci.bodySize) * 2;
            if (ci.bodySize == 0 || ci.dataOffset + span > aobData.size()) continue;
            const uint8_t* cbody = aobData.data() + ci.dataOffset;
            const uint8_t* cmask = cbody + ci.bodySize;
            uintptr_t tgt = 0;
            bool ok = false;
            if (isLea) {
                ok = FindNthLeaIn(newBase, newImageSize, base, begin, end, callIndex, &tgt) &&
                    BytesMatchMask(newBase, newImageSize, base, tgt, cbody, cmask, ci.bodySize);
                if (!ok) {
                    // 兜底：lea 序号同样会漂，扫全部 lea 找匹配者
                    for (uintptr_t va = begin; va + 7 <= end; ++va) {
                        const size_t off = static_cast<size_t>(va - base);
                        if (off + 7 > newImageSize) break;
                        if ((newBase[off] != 0x48 && newBase[off] != 0x4C) ||
                            newBase[off + 1] != 0x8D || (newBase[off + 2] & 0xC7) != 0x05) continue;
                        int32_t dp = 0;
                        std::memcpy(&dp, newBase + off + 3, 4);
                        const uintptr_t t2 = va + 7 + static_cast<intptr_t>(dp);
                        if (BytesMatchMask(newBase, newImageSize, base, t2, cbody, cmask, ci.bodySize)) {
                            ok = true;
                            break;
                        }
                    }
                }
            } else {
                ok = FindNthCallIn(newBase, newImageSize, base, begin, end, callIndex, &tgt) &&
                    BytesMatchMask(newBase, newImageSize, base, tgt, cbody, cmask, ci.bodySize);
                if (!ok) {
                    // 兜底：callIndex 会因编译优化漂移，扫窗口内全部 call 找匹配者。
                    // 实测不加兜底误撤 4.4%、加了 0.3%。
                    ok = FindAnyCallMatchingIn(newBase, newImageSize, base, begin, end,
                        cbody, cmask, ci.bodySize);
                }
            }
            if (!ok) { allOk = false; break; }
        }
        if (!allOk) { mapping[oi] = kUnmatched; ++rejected; }
    }
    return rejected;
}

// old 表 -> new 表的 RVA 矫正核心：构建期（vtable 槽位反推）与运行期查询共用这一份查表口径。
// 规则：二分定位"最后一个 begin_rva <= oldRva"的条目，再向前回扫（封顶 kMaxBackscan）找
// 包含 oldRva 的那条（.pdata 允许嵌套）；命中且已映射时才允许内部偏移，且只在 size 不变时
// 保留偏移；gap（第一个函数之前）或回扫耗尽 -> 退回 leafMap（叶子 AOB / vtable 的反推结果）。
// 查询期不在这里校验 AOB；AOB 只参与建表。返回 0 = 无映射，或内部偏移因 size 变化而无效。
constexpr size_t kMaxBackscan = 64;   // 嵌套深度通常 <= 3，封顶防退化

uint32_t CorrectRvaInTables(uintptr_t oldRva,
    const std::vector<PdataSig>& oldTable,
    const std::vector<uint32_t>& mapping,
    const std::vector<PdataSig>& newTable,
    const std::unordered_map<uint32_t, uint32_t>& leafMap) {
    const size_t n = oldTable.size();
    size_t lo = 0, hi = n;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        if (oldTable[mid].begin_rva <= oldRva) lo = mid + 1;
        else hi = mid;
    }
    if (lo > 0) {
        size_t idx = lo - 1;
        size_t scanned = 0;
        for (;;) {
            const PdataSig& oe = oldTable[idx];
            if (oldRva < static_cast<uintptr_t>(oe.begin_rva) + oe.size) {
                const uint32_t newIdx = mapping[idx];
                if (newIdx == kUnmatched || newIdx >= newTable.size()) return 0;
                const PdataSig& ne = newTable[newIdx];
                const uintptr_t offset = oldRva - oe.begin_rva;
                if (offset == 0) return ne.begin_rva;
                if (ne.size == oe.size) return ne.begin_rva + static_cast<uint32_t>(offset);
                return 0;   // size 变了，内部偏移没有意义
            }
            if (idx == 0 || scanned >= kMaxBackscan) break;
            --idx;
            ++scanned;
        }
    }
    const auto lit = leafMap.find(static_cast<uint32_t>(oldRva));
    return lit != leafMap.end() ? lit->second : 0;
}

// vtable 跨版本定位：矫正槽函数（pdata 或叶子）后，在 new 的 .rdata 段里搜
// 「槽函数绝对地址的指针序列」（vtable 里存的就是槽函数地址指针）。
// 优先级：单个 pdata 槽函数 → 连续 pdata 槽函数组合 → 单个叶子槽函数 → 连续叶子组合。
// 命中唯一则 vtable 新地址 = 命中位置 - 序列首槽 offset。
std::unordered_map<uint32_t, uint32_t> BuildVtableMap(
    const std::vector<VtableInfo>& vtables,
    const std::vector<PdataSig>& oldTable,
    const std::vector<uint32_t>& mapping,
    const std::vector<PdataSig>& newTable,
    std::unordered_map<uint32_t, uint32_t>& leafMap,
    const uint8_t* newBase,
    uint32_t newImageSize,
    uint64_t ptrBase) {
    std::unordered_map<uint32_t, uint32_t> vtableMap;
    if (!newBase || vtables.empty()) return vtableMap;

    // 解析 new 映像的 .rdata 段范围
    uintptr_t rdataVa = 0;
    size_t rdataSize = 0;
    {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(newBase);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(newBase + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                const auto* sec = IMAGE_FIRST_SECTION(nt);
                for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
                    char name[9]{};
                    std::memcpy(name, sec->Name, 8);
                    if (std::strcmp(name, ".rdata") == 0) {
                        rdataVa = sec->VirtualAddress;
                        rdataSize = std::max<size_t>(sec->Misc.VirtualSize, sec->SizeOfRawData);
                        break;
                    }
                }
            }
        }
    }
    if (rdataVa == 0 || rdataSize < 8) return vtableMap;
    const uint8_t* rdataBegin = newBase + rdataVa;
    const uint8_t* rdataEnd = rdataBegin + rdataSize;
    const uint8_t* imgEnd = newBase + newImageSize;
    if (rdataEnd > imgEnd) rdataEnd = imgEnd;

    // .rdata 的 qword 位置索引：(值, 偏移) 全量入表后按值排序，查找用二分。
    //
    // 为什么不是"每个槽全段扫一遍"：1886 个 vtable × 每个 10 来个槽 × 再加一个
    // O(槽数²) 的"任意两槽"回退，几十亿次 memcmp，实盘表现为卡在 callee-pick 之后不动。
    //
    // 为什么不是"每个值只记前两个位置"：那样第三个及以后的出现位置会被漏掉，
    // 直接表现为 vtable 定位数量暴跌（实测叶子 DX11 11,173 → 9,866、GameCore
    // 7,834 → 3,538），因为 vtable 回填全靠它。这里保存**全部**位置。
    const uint32_t rdataBytes = static_cast<uint32_t>(rdataEnd - rdataBegin);
    struct QwordSlot { uint64_t value; uint32_t off; };
    std::vector<QwordSlot> qwordIndex;
    qwordIndex.reserve(rdataBytes / 8);
    for (uint32_t off = 0; off + 8 <= rdataBytes; off += 8) {
        uint64_t v = 0;
        std::memcpy(&v, rdataBegin + off, 8);
        qwordIndex.push_back(QwordSlot{v, off});
    }
    std::sort(qwordIndex.begin(), qwordIndex.end(),
        [](const QwordSlot& a, const QwordSlot& b) { return a.value < b.value; });
    const auto qwordRange = [&](uint64_t v) {
        const auto lo = std::lower_bound(qwordIndex.begin(), qwordIndex.end(), v,
            [](const QwordSlot& a, uint64_t b) { return a.value < b; });
        const auto hi = std::upper_bound(lo, qwordIndex.end(), v,
            [](uint64_t a, const QwordSlot& b) { return a < b.value; });
        return std::make_pair(lo, hi);
    };

    // 在 .rdata 里搜一段 8 字节对齐的指针序列，唯一命中返回位置（否则 nullptr）。
    // 语义与"全段扫描"完全一致：遍历首值的**所有**出现位置，多命中即放弃。
    const auto searchPtrs = [&](const std::vector<uint64_t>& absList) -> const uint8_t* {
        if (absList.empty()) return nullptr;
        const auto range = qwordRange(absList[0]);
        const uint8_t* hit = nullptr;
        int count = 0;
        for (auto it = range.first; it != range.second; ++it) {
            const uint32_t off = it->off;
            if (static_cast<uint64_t>(off) + absList.size() * 8 > rdataBytes) continue;
            const uint8_t* p = rdataBegin + off;
            bool ok = true;
            for (size_t i = 1; i < absList.size(); ++i) {
                uint64_t v = 0;
                std::memcpy(&v, p + i * 8, 8);
                if (v != absList[i]) { ok = false; break; }
            }
            if (ok) {
                if (count == 0) hit = p;
                if (++count > 1) return nullptr;
            }
        }
        return (count == 1) ? hit : nullptr;
    };

    size_t recovered = 0;
    size_t totalBackfill = 0;
    std::unordered_set<uint32_t> claimedVt;
    auto backfillVtable = [&](const VtableInfo& vt, uint32_t vtNew) {
        vtableMap.emplace(vt.old_rva, vtNew);
        size_t backfill = 0;
        for (const VtableSlot& s : vt.slots) {
            if (leafMap.count(s.slotOldRva) != 0) continue;
            const uint64_t slotOff = static_cast<uint64_t>(vtNew) + s.slotOffset;
            if (slotOff + 8 > newImageSize) continue;
            uint64_t ptr = 0;
            std::memcpy(&ptr, newBase + slotOff, 8);
            if (ptr < ptrBase) continue;
            const uint64_t nrva = ptr - ptrBase;
            if (nrva >= newImageSize) continue;
            {
                const auto ita = g_aobByRva.find(s.slotOldRva);
                if (ita != g_aobByRva.end()) {
                    const AobInfo& inf = ita->second;
                    if (inf.bodySize >= 8 &&
                        inf.dataOffset + static_cast<size_t>(inf.bodySize) * 2 <= g_aobData.size() &&
                        nrva + inf.bodySize <= newImageSize) {
                        const uint8_t* bd = g_aobData.data() + inf.dataOffset;
                        const uint8_t* mk = bd + inf.bodySize;
                        bool ok = true;
                        for (size_t k2 = 0; k2 < inf.bodySize; ++k2) {
                            if (mk[k2] && newBase[nrva + k2] != bd[k2]) { ok = false; break; }
                        }
                        if (!ok) continue;
                    }
                }
            }
            if (leafMap.emplace(s.slotOldRva, static_cast<uint32_t>(nrva)).second) ++backfill;
        }
        totalBackfill += backfill;
    };
    for (const VtableInfo& vt : vtables) {
        // 矫正全部槽函数：收集 (offset, 绝对地址, 是否叶子)
        struct SlotC { uint32_t offset; uint64_t abs; bool leaf; int cf; };
        // 槽的置信度：段内配对填出来的 conf=3 是纯位置猜测，不能单独用来定位 vtable
        // （拿错函数的地址去 .rdata 里搜，会搜到它所在的另一个类，整表回填全错）。
        const auto confOfRva = [&](uint32_t rva) -> int {
            size_t lo = 0, hi = oldTable.size();
            while (lo < hi) {
                const size_t mid = lo + (hi - lo) / 2;
                if (oldTable[mid].begin_rva <= rva) lo = mid + 1;
                else hi = mid;
            }
            if (lo == 0) return -1;
            const size_t idx = lo - 1;
            if (oldTable[idx].begin_rva != rva) return -1;
            return idx < g_lastConf.size() ? g_lastConf[idx] : -1;
        };
        std::vector<SlotC> all;
        all.reserve(vt.slots.size());
        for (const VtableSlot& s : vt.slots) {
            const uint32_t f = CorrectRvaInTables(s.slotOldRva, oldTable, mapping, newTable, leafMap);
            if (f == 0) continue;
            const bool leaf = leafMap.find(s.slotOldRva) != leafMap.end();
            // 槽里的指针值：磁盘视图用 ImageBase 作基准（未重定位），内存映像用实际基址
            all.push_back(SlotC{ s.slotOffset, ptrBase + f, leaf, confOfRva(s.slotOldRva) });
        }
        if (all.empty()) continue;

        // 分 pdata 与叶子（slot 按 offset 升序，sidecar 生成端保证）
        std::vector<SlotC> pdataCs, leafCs;
        for (const SlotC& c : all) (c.leaf ? leafCs : pdataCs).push_back(c);

        const uint8_t* hit = nullptr;
        uint32_t hitOffset = 0;

        // 1) 单个 pdata 槽函数
        for (const SlotC& c : pdataCs) {
            if (c.cf == 3) continue;   // 猜测不能单独定位
            const uint8_t* h = searchPtrs({ c.abs });
            if (h) { hit = h; hitOffset = c.offset; break; }
        }
        // 2) 连续 pdata 槽函数组合（2 个起）
        if (!hit && pdataCs.size() >= 2) {
            for (size_t i = 0; i < pdataCs.size() && !hit; ++i) {
                std::vector<uint64_t> seq;
                seq.push_back(pdataCs[i].abs);
                for (size_t j = i + 1; j < pdataCs.size(); ++j) {
                    if (pdataCs[j].offset != pdataCs[j - 1].offset + 8) break;  // 必须连续
                    seq.push_back(pdataCs[j].abs);
                    const uint8_t* h = searchPtrs(seq);
                    if (h) { hit = h; hitOffset = pdataCs[i].offset; break; }
                }
            }
        }
        // 3) 单个叶子槽函数
        if (!hit) {
            for (const SlotC& c : leafCs) {
                if (c.cf == 3) continue;
                const uint8_t* h = searchPtrs({ c.abs });
                if (h) { hit = h; hitOffset = c.offset; break; }
            }
        }
        // 4) 连续叶子槽函数组合（2 个起）
        if (!hit && leafCs.size() >= 2) {
            for (size_t i = 0; i < leafCs.size() && !hit; ++i) {
                std::vector<uint64_t> seq;
                seq.push_back(leafCs[i].abs);
                for (size_t j = i + 1; j < leafCs.size(); ++j) {
                    if (leafCs[j].offset != leafCs[j - 1].offset + 8) break;
                    seq.push_back(leafCs[j].abs);
                    const uint8_t* h = searchPtrs(seq);
                    if (h) { hit = h; hitOffset = leafCs[i].offset; break; }
                }
            }
        }

        // 四级判据都失败时，再试"任意两个已映射槽"（不要求相邻）。
        // 跨版本时槽顺序会变，相邻只是特例；两点在 .rdata 里按各自偏移同时出现、
        // 且恰好 1 处，同样是强证据。
        if (hit == nullptr && all.size() >= 2) {
            for (size_t a2 = 0; a2 < all.size() && hit == nullptr; ++a2) {
                for (size_t b2 = a2 + 1; b2 < all.size() && hit == nullptr; ++b2) {
                    if (all[b2].offset == all[a2].offset) continue;
                    const uint64_t pa = all[a2].abs;
                    const uint64_t pb = all[b2].abs;
                    size_t cnt2 = 0;
                    const uint8_t* cand2 = nullptr;
                    // 同样走索引：遍历 pa 的**全部**出现位置（与全段扫描语义一致）
                    const auto rangePa = qwordRange(pa);
                    for (auto it = rangePa.first; it != rangePa.second && cnt2 <= 1; ++it) {
                        const int64_t base2 = static_cast<int64_t>(it->off) -
                            static_cast<int64_t>(all[a2].offset);
                        const int64_t at2 = base2 + static_cast<int64_t>(all[b2].offset);
                        if (at2 < 0 || static_cast<uint64_t>(at2) + 8 > rdataBytes) continue;
                        uint64_t v3 = 0;
                        std::memcpy(&v3, rdataBegin + at2, 8);
                        if (v3 != pb) continue;
                        cand2 = rdataBegin + base2;
                        ++cnt2;
                    }
                    if (cnt2 == 1 && cand2 != nullptr) {
                        hit = cand2;
                        hitOffset = all[a2].offset;
                    }
                }
            }
        }

        if (hit) {
            const uintptr_t hitRva = static_cast<uintptr_t>(hit - newBase);
            if (hitRva >= hitOffset) {
                const uint32_t vtNew = static_cast<uint32_t>(hitRva - hitOffset);
                claimedVt.insert(vtNew);
                ++recovered;
                backfillVtable(vt, vtNew);
            }
        }
    }

    // 第二轮：第一轮已经占住无歧义的 vtable；对第一轮因候选不唯一而
    // 放弃的旧 vtable，用"候选 - 已占用"消歧。GetUnit 的旧 Unit vtable
    // 只靠 950B60 一个槽定位；950B90 同时出现在 City/Unit 两个 vtable，
    // 第一轮会放弃，第二轮排除 City 后只剩 Unit，再回填 slot 0 的 GetUnit。
    size_t round2 = 0, round2Ambiguous = 0, round2Empty = 0;
    for (const VtableInfo& vt : vtables) {
        if (vtableMap.find(vt.old_rva) != vtableMap.end()) continue;
        struct SlotC { uint32_t offset; uint64_t abs; bool leaf; int cf; };
        const auto confOfRva2 = [&](uint32_t rva) -> int {
            size_t lo = 0, hi = oldTable.size();
            while (lo < hi) {
                const size_t mid = lo + (hi - lo) / 2;
                if (oldTable[mid].begin_rva <= rva) lo = mid + 1;
                else hi = mid;
            }
            if (lo == 0) return -1;
            const size_t idx = lo - 1;
            if (oldTable[idx].begin_rva != rva) return -1;
            return idx < g_lastConf.size() ? g_lastConf[idx] : -1;
        };
        std::vector<SlotC> all;
        all.reserve(vt.slots.size());
        for (const VtableSlot& s : vt.slots) {
            const uint32_t f = CorrectRvaInTables(s.slotOldRva, oldTable, mapping, newTable, leafMap);
            if (f == 0) continue;
            const bool leaf = leafMap.find(s.slotOldRva) != leafMap.end();
            all.push_back(SlotC{ s.slotOffset, ptrBase + f, leaf, confOfRva2(s.slotOldRva) });
        }
        if (all.empty()) continue;
        std::vector<uint32_t> cand;
        bool firstSlot = true;
        for (const SlotC& c : all) {
            if (c.cf == 3) continue;
            std::vector<uint32_t> cur;
            const auto range = qwordRange(c.abs);
            for (auto it = range.first; it != range.second; ++it) {
                if (it->off < c.offset) continue;
                const int64_t base2 = static_cast<int64_t>(it->off) - static_cast<int64_t>(c.offset);
                const uint8_t* candBase = rdataBegin + base2;
                if (candBase < newBase || candBase + 8 > imgEnd) continue;
                const uint32_t vtNew = static_cast<uint32_t>(candBase - newBase);
                if (vtNew >= newImageSize) continue;
                cur.push_back(vtNew);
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
        if (firstSlot || cand.empty()) { ++round2Empty; continue; }
        cand.erase(std::remove_if(cand.begin(), cand.end(),
            [&](uint32_t v) { return claimedVt.count(v) != 0; }), cand.end());
        if (cand.size() != 1) { ++round2Ambiguous; continue; }
        const uint32_t vtNew = cand[0];
        claimedVt.insert(vtNew);
        backfillVtable(vt, vtNew);
        ++recovered;
        ++round2;
    }
    if (round2 != 0) {
        Logger::Log("SymbolMatch: vtable round2 located %zu (ambiguous %zu, empty %zu)",
            round2, round2Ambiguous, round2Empty);
    }
    if (recovered != 0) {
        Logger::Log("SymbolMatch: vtable recovery matched %zu, slot backfill %zu", recovered,
            totalBackfill);
    }
    return vtableMap;
}

// exe 目录下 Civ6DllLoader\pdata_cache.bin（目录不存在则创建）
std::wstring CachePath(uint32_t imageId) {
    wchar_t exePath[MAX_PATH]{};
    if (!GetModuleFileNameW(nullptr, exePath, MAX_PATH)) return {};
    std::wstring dir(exePath);
    const size_t slash = dir.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    dir.resize(slash + 1);
    dir += kCacheDirName;
    CreateDirectoryW(dir.c_str(), nullptr);  // 已存在则忽略失败（后续写失败仅记日志）
    dir += L"\\";
    if (imageId == kHookImageGameCoreXP2) {
        dir += kCacheFileName;               // GameCoreXP2 用固定名
    } else {
        dir += L"pdata_cache_";
        dir += std::to_wstring(imageId);
        dir += L".bin";
    }
    return dir;
}

// v4 载荷：mapping(entryCount×4) + conf(entryCount×1) + leaf(leafCount×9)
bool LoadCache(const std::wstring& path, uint64_t fingerprint, uint64_t oldFingerprint,
    uint32_t imageTimestamp, size_t expectedCount, size_t newCount,
    std::vector<uint32_t>& outMap, std::vector<uint8_t>& outConf,
    std::unordered_map<uint32_t, uint32_t>& outLeaf,
    std::unordered_map<uint32_t, uint8_t>& outLeafConf) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    bool ok = false;
    do {
        LARGE_INTEGER li{};
        if (!GetFileSizeEx(file, &li) || li.QuadPart < static_cast<LONGLONG>(sizeof(CacheHeader))) break;
        const size_t fileSize = static_cast<size_t>(li.QuadPart);
        std::vector<uint8_t> buf(fileSize);
        DWORD read = 0;
        if (!ReadFile(file, buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr) ||
            read != buf.size()) break;
        CacheHeader hdr{};
        std::memcpy(&hdr, buf.data(), sizeof(hdr));
        if (std::memcmp(hdr.magic, kCacheMagic, 4) != 0 || hdr.version != kCacheVersion) break;
        if ((hdr.flags & kCacheFlagComplete) == 0) break;
        if (hdr.fingerprint != fingerprint || hdr.oldFingerprint != oldFingerprint ||
            hdr.imageTimestamp != imageTimestamp || hdr.entryCount != expectedCount) break;

        const uint64_t mapBytes = static_cast<uint64_t>(hdr.entryCount) * sizeof(uint32_t);
        const uint64_t confBytes = static_cast<uint64_t>(hdr.entryCount) * sizeof(uint8_t);
        const uint64_t leafBytes = static_cast<uint64_t>(hdr.leafCount) * sizeof(CacheLeaf);
        const uint64_t need = sizeof(CacheHeader) + mapBytes + confBytes + leafBytes;
        if (need > fileSize) break;

        const uint8_t* p = buf.data() + sizeof(CacheHeader);
        outMap.resize(hdr.entryCount);
        std::memcpy(outMap.data(), p, static_cast<size_t>(mapBytes));
        p += mapBytes;
        outConf.assign(p, p + confBytes);
        p += confBytes;
        outLeaf.clear();
        outLeaf.reserve(hdr.leafCount);
        outLeafConf.clear();
        outLeafConf.reserve(hdr.leafCount);
        for (uint32_t i = 0; i < hdr.leafCount; ++i) {
            CacheLeaf le{};
            std::memcpy(&le, p + static_cast<size_t>(i) * sizeof(CacheLeaf), sizeof(le));
            outLeaf[le.oldRva] = le.newRva;
            outLeafConf[le.oldRva] = le.conf;
        }

        bool valid = true;
        for (const uint32_t newIdx : outMap) {
            if (newIdx != kUnmatched && static_cast<size_t>(newIdx) >= newCount) {
                valid = false;
                break;
            }
        }
        if (!valid) {
            outMap.clear();
            outConf.clear();
            outLeaf.clear();
            outLeafConf.clear();
            break;
        }
        ok = true;
    } while (false);
    CloseHandle(file);
    return ok;
}

// 全或无：先写 <name>.tmp，成功后用 MoveFileEx 原子替换正式文件。
// 中途崩溃只会留下 .tmp，下次覆盖；正式文件要么是上一份完整的，要么不存在。
bool SaveCache(const std::wstring& path, uint64_t fingerprint, uint64_t oldFingerprint,
    uint32_t imageTimestamp, const std::vector<uint32_t>& map,
    const std::vector<uint8_t>& conf,
    const std::unordered_map<uint32_t, uint32_t>& leaf,
    const std::unordered_map<uint32_t, uint8_t>& leafConf) {
    const std::wstring tmpPath = path + L".tmp";
    HANDLE file = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;

    std::vector<CacheLeaf> leaves;
    leaves.reserve(leaf.size());
    for (const auto& kv : leaf) {
        CacheLeaf le{};
        le.oldRva = kv.first;
        le.newRva = kv.second;
        const auto it = leafConf.find(kv.first);
        le.conf = (it == leafConf.end()) ? static_cast<uint8_t>(2) : it->second;
        leaves.push_back(le);
    }

    CacheHeader hdr{};
    std::memcpy(hdr.magic, kCacheMagic, 4);
    hdr.version = kCacheVersion;
    hdr.fingerprint = fingerprint;
    hdr.oldFingerprint = oldFingerprint;
    hdr.entryCount = static_cast<uint32_t>(map.size());
    hdr.imageTimestamp = imageTimestamp;
    hdr.flags = kCacheFlagComplete;
    hdr.leafCount = static_cast<uint32_t>(leaves.size());
    bool ok = false;
    DWORD written = 0;
    do {
        if (!WriteFile(file, &hdr, sizeof(hdr), &written, nullptr) || written != sizeof(hdr)) break;
        if (!map.empty()) {
            written = 0;
            const DWORD bytes = static_cast<DWORD>(map.size() * sizeof(uint32_t));
            if (!WriteFile(file, map.data(), bytes, &written, nullptr) || written != bytes) break;
        }
        if (!conf.empty()) {
            written = 0;
            const DWORD bytes = static_cast<DWORD>(conf.size());
            if (!WriteFile(file, conf.data(), bytes, &written, nullptr) || written != bytes) break;
        }
        if (!leaves.empty()) {
            written = 0;
            const DWORD bytes = static_cast<DWORD>(leaves.size() * sizeof(CacheLeaf));
            if (!WriteFile(file, leaves.data(), bytes, &written, nullptr) || written != bytes) break;
        }
        ok = true;
    } while (false);
    CloseHandle(file);
    if (!ok) {
        DeleteFileW(tmpPath.c_str());
        return false;
    }
    // 原子替换：要么换成新的完整文件，要么保持旧文件不动
    if (!MoveFileExW(tmpPath.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(tmpPath.c_str());
        return false;
    }
    return true;
}

// 在给定上下文中矫正 old_rva -> new_rva（需持有 g_mutex 调用）。
// 表就绪判定 + 恒等短路在这里；真正的映射规则只有 CorrectRvaInTables 一份，
// 避免"运行期查询"与"构建期 vtable 反推"两套口径漂移。
uintptr_t CorrectRvaLocked(const ContextState& ctx, uintptr_t oldRva) {
    // 版本一致：跳过一切 pdata 匹配，直接恒等解析（gap 符号/vtable 的 RVA 也有效）
    if (ctx.identical) return oldRva;
    if (!ctx.tableReady) return 0;
    // 快路径：函数起点（pdata 与叶子都在 flatMap 里，字节确认已在建表时做完）。
    const auto it = ctx.flatMap.find(static_cast<uint32_t>(oldRva));
    if (it != ctx.flatMap.end()) return static_cast<uintptr_t>(it->second);
    // 慢路径：函数内部的任意 RVA（hook 站点、vtable 槽等都可能不在起点）。
    // 找到包含它的旧函数，取映射后的新起点再补上同样的偏移。
    if (ctx.oldPdata.empty() || ctx.newPdata.empty() ||
        ctx.map.size() != ctx.oldPdata.size()) {
        return 0;
    }
    return CorrectRvaInTables(oldRva, ctx.oldPdata, ctx.map, ctx.newPdata, ctx.leafMap);
}

// 清空全部解析状态（上下文 + 构建用临时 globals）：Init 起始与候选重试前调用。
void ResetAllParsedState() {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_contexts.clear();
    g_oldPdata.clear();
    g_symbols.clear();
    g_vtableSlots.clear();
    g_nameArena.clear();
    g_stringArena.clear();
    g_stringOffsets.clear();
    g_strRefData.clear();
    g_byDemangled.clear();
    g_byMangled.clear();
    g_headHashByRva.clear();
    g_aobData.clear();
    g_aobByRva.clear();
    g_oldFingerprint = 0;
    g_identical = false;
    g_leafMap.clear();
    g_baseSizeOfImage = 0;
    g_baseTimeDateStamp = 0;
    g_loaded = false;
    g_newPdata.clear();
    g_map.clear();
    g_tableReady = false;
}

// 数据已搬进 g_contexts 后清掉构建用临时 globals。
void ClearTempGlobals() {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_oldPdata.clear();
    g_symbols.clear();
    g_vtableSlots.clear();
    g_nameArena.clear();
    g_stringArena.clear();
    g_stringOffsets.clear();
    g_strRefData.clear();
    g_byDemangled.clear();
    g_byMangled.clear();
    g_headHashByRva.clear();
    g_aobData.clear();
    g_aobByRva.clear();
    g_leafMap.clear();
    g_newPdata.clear();
    g_map.clear();
    g_loaded = false;
    g_tableReady = false;
}
}  // namespace

// Init 的实现体。调用方（公开入口 Init）必须已持 g_buildMutex —— 这里不再重复取，
// 因为 g_buildMutex 是普通 std::mutex（不可重入）。
static bool InitImpl(HMODULE runtimeModule, uint32_t activeExeImageId,
    const wchar_t* activeExePath, const wchar_t* gameCorePath) {
    // 候选来源与优先级：
    //  1) 旁路文件 Civ6DllLoader.symdb.bin（开发用覆盖：测新符号库无需重编）。
    //  2) RCDATA 102：部署产物。
    // 任一候选解析失败都继续尝试下一个：保住"旁路文件损坏/版本不认识时仍可用内嵌资源"的回退链。
    ResetAllParsedState();

    std::vector<uint8_t> fileBlob;
    const bool haveFile = LoadSidecarFromFile(runtimeModule, fileBlob);

    struct Candidate {
        const char* tag;
        bool isResource;
    };
    std::vector<Candidate> order;
    if (haveFile) order.push_back(Candidate{ "file", false });
    order.push_back(Candidate{ "rcdata", true });

    // RCDATA 按需加载：只有轮到它当候选时才解压（避免开发用旁路文件生效时白解 44MB）。
    std::vector<uint8_t> resourceBlob;
    bool resourceTried = false;
    for (const Candidate& candidate : order) {
        const std::vector<uint8_t>* bytes = &fileBlob;
        if (candidate.isResource) {
            if (!resourceTried) {
                resourceTried = true;
                if (!LoadSidecarFromResource(runtimeModule, resourceBlob)) {
                    Logger::Error("SymbolMatch: sidecar source=rcdata unavailable");
                    continue;
                }
            }
            bytes = &resourceBlob;
        }
        ResetAllParsedState();   // 候选之间不留半解析的上下文
        if (ParseContainer(bytes->data(), bytes->size(), candidate.tag, activeExeImageId, activeExePath, gameCorePath)) {
            Logger::Log("SymbolMatch: sidecar source=%s (%zu bytes)", candidate.tag, bytes->size());
            ClearTempGlobals();
            return true;
        }
        Logger::Error("SymbolMatch: sidecar source=%s parse failed; trying next source", candidate.tag);
    }
    Logger::Error("SymbolMatch: no sidecar (Civ6DllLoader.symdb.bin or RCDATA 102) - pdata correction unavailable");
    return false;
}

// 公开入口：解析/分配异常必须在这里被吃掉。BuildNewTable 有同款保护（见其 try/catch），
// Init 之前没有 —— 畸形 sidecar 触发的大分配（std::bad_alloc / length_error）会一路从
// RuntimeEntry::WorkerMain 逃出工作线程入口 -> std::terminate -> 带崩游戏进程。
bool Init(HMODULE runtimeModule, uint32_t activeExeImageId,
    const wchar_t* activeExePath, const wchar_t* gameCorePath) {
    // 解析阶段会写进程级 globals（ParseModuleData），与 BuildNewTable 的暂存区互斥。
    std::lock_guard<std::mutex> buildLock(g_buildMutex);
    try {
        return InitImpl(runtimeModule, activeExeImageId, activeExePath, gameCorePath);
    } catch (...) {
        Logger::Log("SymbolMatch: Init exception; sidecar unusable this session");
        ResetAllParsedState();   // 不留半解析的上下文
        return false;
    }
}

// 磁盘缓存自校验：拒绝"结构上不可能是 AlignTables 产出"的映射。
// 合法映射的每一条都必然满足下面三条之一（AlignTables 四条产出路径的不变量）：
//   ① pdata 签名完全相等（窗口哈希锚点 / 锚点间插值 / 首尾外推）；
//   ② sidecar 带该 old_rva 的头 hash，且新映像同一函数头字节的归一化哈希相等（头 hash 局部恢复）；
//   ③ sidecar 带该 old_rva 的函数体 AOB（函数体 AOB 恢复）。
// 抽头/尾 + 最多 64 个等距条目逐条判定。**不做单调性检查**：头 hash / AOB 恢复允许非单调，
// 硬加单调性会误杀合法缓存。抽样判定失败 = 缓存被改坏/来路不明 -> 丢掉重算（fail-closed）。
static bool ValidateCachedMap(const std::vector<PdataSig>& oldTable,
    const std::vector<uint32_t>& map,
    const std::vector<PdataSig>& newTable,
    const std::unordered_map<uint32_t, uint64_t>& headHashByRva,
    const uint8_t* newBase, uint32_t newImageSize,
    size_t& outChecked, size_t& outBad) {
    outChecked = 0;
    outBad = 0;
    const size_t n = oldTable.size();
    if (n == 0 || map.size() != n || newTable.empty()) return false;

    auto checkOne = [&](size_t oi) -> bool {
        const uint32_t ni = map[oi];
        if (ni == kUnmatched) return true;
        ++outChecked;
        if (static_cast<size_t>(ni) >= newTable.size()) { ++outBad; return false; }
        const PdataSig& oe = oldTable[oi];
        const PdataSig& ne = newTable[ni];
        // 有头 hash 证据时**以它为准**：SizeOfImage 之外，函数尺寸 + unwind hash 相同并不
        // 意味着同一段代码——函数体被换位、或两个函数碰巧同尺寸同展开信息时，只凭这两项
        // 相等就接受缓存，等于把已有的更强证据丢掉（review #3 的复现正是这种构造）。
        const auto hit = headHashByRva.find(oe.begin_rva);
        const bool haveHead = (hit != headHashByRva.end() && newBase != nullptr && ne.prologSize != 0);
        if (haveHead) {
            const size_t headLen = ne.prologSize < 32 ? ne.prologSize : 32;
            if (static_cast<uint64_t>(ne.begin_rva) + headLen <= newImageSize &&
                HeadHashOf(newBase, newImageSize, ne, headLen) == hit->second) {
                return true;
            }
            ++outBad;
            return false;   // 头字节不符：缓存已过期，不降级到 ①/③
        }
        // 没有头 hash 的条目（sidecar 只给函数符号带头 hash）：
        //   ① pdata 签名完全相等 —— AlignTables 的窗口锚点 / 插值 / 外推都产出这种映射；
        //   ③ 有函数体 AOB 记录 —— AlignTables 的 AOB 恢复路径。逐条重跑 AOB 搜索代价等于
        //      重新匹配，所以这里只在"没有更强证据"时接受。
        if (oe.size == ne.size && oe.unwind_hash == ne.unwind_hash) return true;   // ①
        if (g_aobByRva.find(oe.begin_rva) != g_aobByRva.end()) return true;        // ③
        ++outBad;
        return false;
    };

    if (!checkOne(0)) return false;
    const size_t step = (n > 64) ? (n / 64) : 1;
    for (size_t oi = step; oi + 1 < n; oi += step) {
        if (!checkOne(oi)) return false;
    }
    return checkOne(n - 1);
}

// 注意：**exe 与 GameCore 都走这条路径**（InitEarly 对当前 exe 调 BuildNewTable，
// AttachGameCore 对 GameCore 调）。参数名沿用历史的 gameCore，语义是"目标映像模块"。
static bool BuildNewTableImpl(uint32_t imageId, const uint8_t* imageBase,
    uint32_t imageSizeOfImage, bool fromDisk) {
    const HMODULE gameCore = reinterpret_cast<HMODULE>(const_cast<uint8_t*>(imageBase));
    (void)gameCore;   // 保留名字仅用于日志/历史注释；实际只用 imageBase
    (void)imageSizeOfImage;
    const auto tMatch0 = std::chrono::steady_clock::now();
    auto tStage = tMatch0;
    auto stageMs = [&tStage]() {
        const auto now = std::chrono::steady_clock::now();
        const double ms = std::chrono::duration<double, std::milli>(now - tStage).count();
        tStage = now;
        return ms;
    };
    // 每个阶段跑完立刻打一次 matched 快照：只打总耗时看不出是哪一段在丢条，
    // 对齐离线镜像时要能逐段比（离线打的就是 [v1]/[v3]/[order] 这些数）。

    std::vector<PdataSig> oldTable;
    std::unordered_map<uint32_t, uint64_t> headHashByRva;
    std::vector<VtableInfo> vtables;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        if (!g_loaded || g_oldPdata.empty()) {
            Logger::Error("SymbolMatch: BuildNewTable without sidecar (Init failed)");
            return false;
        }
        oldTable = g_oldPdata;
        headHashByRva = g_headHashByRva;
        for (const Symbol& sym : g_symbols) {
            if (sym.kind == 1 && sym.slotCount != 0 &&
                static_cast<size_t>(sym.slotOff) + sym.slotCount <= g_vtableSlots.size()) {
                VtableInfo vi;
                vi.old_rva = sym.old_rva;
                vi.slots.assign(g_vtableSlots.begin() + sym.slotOff,
                    g_vtableSlots.begin() + sym.slotOff + sym.slotCount);
                vtables.push_back(std::move(vi));
            }
        }
    }

    std::vector<PdataSig> newTable;
    uint64_t fingerprint = 0;
    uint32_t imageSize = 0;
    uint32_t timeDateStamp = 0;
    uint32_t normalizedImageSize = 0;
    if (!ParseNewPdataFromBase(imageBase, newTable, fingerprint, imageSize, timeDateStamp,
            &normalizedImageSize)) {
        Logger::Error("SymbolMatch: BuildNewTable failed to parse new .pdata");
        return false;
    }
    Logger::Log("SymbolMatch: new pdata entries=%zu fingerprint=0x%016llX sizeOfImage=0x%08X "
                "normalized=0x%08X",
        newTable.size(), static_cast<unsigned long long>(fingerprint),
        imageSize, normalizedImageSize);

    std::vector<uint32_t> mapping;
    // 叶子映射与置信度：跨版本管线里由 叶子AOB/传播/vtable/收口 共同产生；
    // 缓存命中时整份从缓存恢复（所以必须在这里就声明，不能留到管线开头）。
    std::unordered_map<uint32_t, uint32_t> leafMap;
    std::unordered_map<uint32_t, uint32_t> leafMapEarly;   // 字符串阶段先占住的叶子
    bool fromCache = false;
    size_t anchors = 0;
    // 缓存只在**整条管线跑完**之后才写（见函数末尾）。这里记路径，3340 处填。
    std::wstring pendingCachePath;


    // 身份判定（与 sidecar 头记录的两项比对，顺序即优先级）：
    //  1) 去 DRM SizeOfImage + TimeDateStamp 相同 = 同一模块构建（当前 exe 或 GameCore 都走这条
    //     路径；只有 exe 有 DRM 段）-> 直接恒等映射，不再比较 pdata 表。
    //  2) 头身份不同 -> 逐条比较 pdata 表；完全一致（纯重建、函数边界未变）同样恒等映射。
    //  3) 头身份与 pdata 都不同 -> 才启动跨版本匹配（缓存 / AlignTables / 叶子 AOB / vtable）。
    //
    // 比的是 NormalizedSizeOfImage（剥掉末尾 .bind 等 DRM 段后的值）而非 PE 原始 SizeOfImage：
    // 同一份代码去不去 DRM，.bind 段的有无会让 SizeOfImage 差 0x33000，而 TDS 与 pdata 逐字节不变。
    // sidecar 的 baseSizeOfImage 记的也是去 DRM 视图，两边口径一致。
    bool headerIdentity = false;
    bool identical = false;
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        headerIdentity = (normalizedImageSize == g_baseSizeOfImage &&
                          timeDateStamp == g_baseTimeDateStamp);
        if (headerIdentity && fingerprint != g_oldFingerprint) {
            // 头身份相同但 pdata 指纹不同：sidecar 的身份字段与表内容来自不同 DLL，
            // 或者两个构建恰好头相同而函数表已变（热修后重打包）。
            // **不能据此判恒等** —— 恒等意味着"查询直接返回输入 RVA"，
            // 那会把 A 构建的 RVA 当成 B 构建里的函数地址，且连 AOB 兜底都不会触发。
            Logger::Log("SymbolMatch: header identity match but pdata fingerprint differs "
                        "(new=0x%016llX sidecar=0x%016llX); falling back to table comparison",
                static_cast<unsigned long long>(fingerprint),
                static_cast<unsigned long long>(g_oldFingerprint));
            headerIdentity = false;
        }
    }

    if (headerIdentity) {
        identical = true;
        Logger::Log("SymbolMatch: identity by header (size=0x%08X ts=0x%08X) -> identity mapping",
            normalizedImageSize, timeDateStamp);
    } else {
        identical = oldTable.size() == newTable.size();
        if (identical) {
            for (size_t i = 0; i < oldTable.size(); ++i) {
                if (oldTable[i].begin_rva != newTable[i].begin_rva ||
                    oldTable[i].size != newTable[i].size ||
                    oldTable[i].unwind_hash != newTable[i].unwind_hash) {
                    identical = false;
                    break;
                }
            }
        }
        if (identical) {
            // 两侧都用归一口径：sidecar 的 baseSizeOfImage 是去 DRM 视图，这里若打原始
            // SizeOfImage，跑未剥离 DRM 的原版 exe 会打出 "0x3704000 vs 0x36d1000" 的
            // 假差异，恰好是 NormalizedSizeOfImage 要消除的那种误导。
            Logger::Log("SymbolMatch: header identity differs (size 0x%08X vs 0x%08X, ts 0x%08X vs 0x%08X) "
                        "but pdata tables identical -> identity mapping",
                normalizedImageSize, g_baseSizeOfImage, timeDateStamp, g_baseTimeDateStamp);
        } else {
            Logger::Log("SymbolMatch: header identity and pdata both differ -> cross-version matching "
                        "(old=%zu new=%zu)", oldTable.size(), newTable.size());
        }
    }

    const uint8_t* newBase = imageBase;
    g_newBase = reinterpret_cast<uintptr_t>(imageBase);

    // 映像里"绝对指针"的基准基址。
    //
    // 内存映像：指针值 = 实际加载基址 + rva，基准就是模块地址。
    // 磁盘映像：文件里的指针是**链接基址**（OptionalHeader.ImageBase，exe 为 0x140000000）
    //   + rva，加载器映射时才按 .reloc 改写。我们读的是未重定位的文件，所以基准必须是
    //   ImageBase，不能是缓冲区地址——否则 vtable 定位一个都搜不到（实测 leafMap
    //   11,173 → 9,866，正好是 vtable 回填那部分）。
    const auto* imgDos = reinterpret_cast<const IMAGE_DOS_HEADER*>(imageBase);
    const auto* imgNt = (imgDos->e_magic == IMAGE_DOS_SIGNATURE)
        ? reinterpret_cast<const IMAGE_NT_HEADERS*>(imageBase + imgDos->e_lfanew)
        : nullptr;
    const bool imgNtOk = (imgNt != nullptr && imgNt->Signature == IMAGE_NT_SIGNATURE);
    const uint64_t ptrBase = (fromDisk && imgNtOk)
        ? static_cast<uint64_t>(imgNt->OptionalHeader.ImageBase)
        : static_cast<uint64_t>(reinterpret_cast<uintptr_t>(imageBase));

    if (identical) {
        mapping.resize(oldTable.size());
        for (size_t i = 0; i < mapping.size(); ++i) mapping[i] = static_cast<uint32_t>(i);
        Logger::Log("SymbolMatch: identity mapping entries=%zu", mapping.size());
    } else {
        const std::wstring cachePath = CachePath(imageId);
        pendingCachePath = cachePath;   // 末尾统一写（存最终映射，不是 AlignTables 的中间态）
        bool cacheAccepted = false;
        std::vector<uint8_t> cachedConf;
        std::unordered_map<uint32_t, uint32_t> cachedLeaf;
        std::unordered_map<uint32_t, uint8_t> cachedLeafConf;
        if (!cachePath.empty() && LoadCache(cachePath, fingerprint, g_oldFingerprint,
                timeDateStamp, oldTable.size(), newTable.size(), mapping, cachedConf,
                cachedLeaf, cachedLeafConf)) {
            size_t checked = 0;
            size_t bad = 0;
            if (ValidateCachedMap(oldTable, mapping, newTable, headHashByRva, newBase,
                    imageSize, checked, bad)) {
                cacheAccepted = true;
                fromCache = true;
                // 恢复管线跑完之后的全部状态：命中 = 什么都没跑，而不是"跑了一半"。
                g_lastConf = std::move(cachedConf);
                leafMap = std::move(cachedLeaf);
                g_leafConf = std::move(cachedLeafConf);
                Logger::Log("SymbolMatch: cache hit (fingerprint=0x%016llX, entries=%zu, "
                            "leaf=%zu, self-check ok: %zu sampled)",
                    static_cast<unsigned long long>(fingerprint), mapping.size(),
                    leafMap.size(), checked);
            } else {
                Logger::Error("SymbolMatch: cache rejected by self-validation (sampled=%zu bad=%zu); "
                            "recomputing (fail-closed)", checked, bad);
                mapping.clear();
            }
        }
        if (!cacheAccepted) {
            g_computedCrossVersion.store(true, std::memory_order_release);
            // 到这里才确定要跑完整管线：挂起其他线程 + 日志走旁路。
            // 缓存命中的路径根本不会进来。
            // （不挂起线程，原因见上面的说明块）
            // 真正要跑完整条跨版本管线了（20~40 秒）。这段时间游戏窗口是"卡住"的，
            // 起一个无关闭按钮的置顶提示窗，结束后由 SplashGuard 关掉。
            MatchSplash::Show();
            g_deferFill = true;   // 段内配对推迟到本函数末尾（内容证据之后）
            mapping = AlignTables(oldTable, newTable, headHashByRva, newBase, imageSize, anchors,
                &leafMapEarly);
            Logger::Log("SymbolMatch: aligned old=%zu new=%zu anchors=%zu",
                oldTable.size(), newTable.size(), anchors);
            Logger::Log("SymbolMatch: [stage] %-12s %9.1f ms", "align", stageMs());
            {
                size_t mm = 0;
                for (uint32_t v : mapping) if (v != kUnmatched) ++mm;
                Logger::Log("SymbolMatch: [stage] matched after align: %zu", mm);
            }
        }
    }

    // 叶子函数 AOB 匹配 + vtable 槽位反推（仅跨版本；版本一致时恒等解析，无需匹配）
    // 缓存命中的话这一整段都不跑：leafMap / g_lastConf 已经从缓存恢复成最终态。
    if (!identical && !fromCache) {
        // 字符串阶段在 AlignTables 里已经跑过（内容证据优先），这里接上它的结果
        for (const auto& kv : leafMapEarly) leafMap.emplace(kv.first, kv.second);
        auto aobLeaf = BuildLeafMap(oldTable, mapping, newTable, newBase, imageSize);
        for (const auto& kv : aobLeaf) leafMap.emplace(kv.first, kv.second);
        Logger::Log("SymbolMatch: [stage] %-12s %9.1f ms", "leaf-aob", stageMs());
        {
            size_t mm = 0;
            for (uint32_t v : mapping) if (v != kUnmatched) ++mm;
            Logger::Log("SymbolMatch: [stage] matched after leaf-aob: %zu", mm);
        }

        // 沿调用图向前传播（多轮）：用已定位函数的 vices 给被调函数定位。
        // 新定位出来的叶子也进入队列继续展开。只写 leafMap，不动 pdata 的 mapping。
        if (!g_aobOrder.empty() && !g_viceData.empty()) {
            // 分层：先跑深度 3（强证据链），后面字符串阶段之后再补深度 2。
            const size_t propHit = RecoverByCalleePropagation(g_aobOrder, g_viceData,
                g_aobByRva, g_aobData, oldTable, mapping, newTable, newBase, imageSize, leafMap, 2);
            Logger::Log("SymbolMatch: callee propagation matched %zu", propHit);
            Logger::Log("SymbolMatch: [stage] %-12s %9.1f ms", "callee-prop", stageMs());
            {
                size_t mm = 0;
                for (uint32_t v : mapping) if (v != kUnmatched) ++mm;
                Logger::Log("SymbolMatch: [stage] matched after callee-prop: %zu", mm);
            }
        }
        // 字符串反查 + AOB 验证：补上"短函数切不出 8 字节种子"的那批
        const size_t strHit = ResolveLeavesByStrings(oldTable, mapping, newTable, newBase, imageSize, leafMap);
        Logger::Log("SymbolMatch: [stage] %-12s %9.1f ms", "strings", stageMs());
        {
            size_t mm = 0;
            for (uint32_t v : mapping) if (v != kUnmatched) ++mm;
            Logger::Log("SymbolMatch: [stage] matched after strings: %zu", mm);
        }
        if (strHit != 0) {
            Logger::Log("SymbolMatch: string-based leaf recovery matched %zu", strHit);
        }

        // 第二轮传播（深度 2，中置信度）：字符串阶段补进来的叶子可以继续往前展开。
        if (!g_aobOrder.empty() && !g_viceData.empty()) {
            const size_t propHit2 = RecoverByCalleePropagation(g_aobOrder, g_viceData,
                g_aobByRva, g_aobData, oldTable, mapping, newTable, newBase, imageSize, leafMap, 2);
            if (propHit2 != 0) {
                Logger::Log("SymbolMatch: callee propagation (depth2) +%zu", propHit2);
            }
        }

        // 对齐离线镜像：vice 复核只在早期（传播之后、头哈希恢复之前）做一次。
        // 离线没有这里的第二次，而这里每次会撤掉 1,600 条左右——撤掉的槽位
        // 由后面的段内配对重新填，净效果是把已定位的换成猜的。
        // 保留代码，用 #if 0 关掉，方便对照。
#if 0
        if (!g_aobOrder.empty() && !g_viceData.empty()) {
            const size_t rejected = VerifyVices(g_aobOrder, g_viceData, g_aobByRva, g_aobData,
                oldTable, mapping, newTable, newBase, imageSize, &g_lastConf, 2);
            if (rejected != 0) {
                Logger::Log("SymbolMatch: vice check rejected %zu of %zu", rejected, mapping.size());
            }
        }
#endif

        // 段内单调配对（位置猜测）：放在 vtable 之前、所有内容证据之后。
        // 它只能填到此仍空着的槽位，且候选须与旧函数的被调用次数一致。
        {
            const size_t filled = FillGapsDeferred(oldTable, newTable, mapping, g_lastConf,
                g_aobOrder, g_viceData, newBase, imageSize);
            if (filled != 0) Logger::Log("SymbolMatch: gap fill %zu", filled);
            }

        // 多候选消歧：用「被调集合」裁决。
        // 同尺寸、同展开信息的模板族字节上分不开，但调用的函数不同：
        // 旧侧被调来自容器的 vices（构建期按精确函数边界记录），新侧候选的 call
        // 用 pdata 的 size 精确扫描，再经反向映射（只用强/中置信度）译回旧 RVA 比对。
        // 候选里只有 1 个与该函数的被调集合有交集 -> 采纳；否则放弃（fail-closed）。
        if (!g_aobOrder.empty() && !g_viceData.empty() && newBase != nullptr) {
            std::unordered_map<uint32_t, uint32_t> inv;
            inv.reserve(newTable.size() * 2);
            // 正向表：旧 RVA -> 新地址（只收强/中置信度）。位置精确匹配要用它
            // 把"旧侧第 k 条 call 指向的 callee"译成新映像里的地址。
            std::unordered_map<uint32_t, uint32_t> fwd;
            fwd.reserve(newTable.size() + 16384);
            for (size_t i = 0; i < oldTable.size(); ++i) {
                if (mapping[i] == kUnmatched) continue;
                if (i < g_lastConf.size() && g_lastConf[i] == 3) continue;
                inv.emplace(newTable[mapping[i]].begin_rva, oldTable[i].begin_rva);
                fwd.emplace(oldTable[i].begin_rva, newTable[mapping[i]].begin_rva);
            }
            for (const auto& kvL : leafMap) fwd.emplace(kvL.first, kvL.second);
            std::unordered_map<uint64_t, std::vector<uint32_t>> bySeed;   // 8 字节
            std::unordered_map<uint32_t, std::vector<uint32_t>> bySeed4;  // 4 字节（掩码里没有 8 字节必配段时用）
            bySeed.reserve(newTable.size());
            bySeed4.reserve(newTable.size());
            for (size_t j = 0; j < newTable.size(); ++j) {
                const uint32_t b = newTable[j].begin_rva;
                if (static_cast<uint64_t>(b) + 8 <= imageSize) {
                    uint64_t k8 = 0;
                    std::memcpy(&k8, newBase + b, 8);
                    bySeed[k8].push_back(static_cast<uint32_t>(j));
                }
                if (static_cast<uint64_t>(b) + 4 <= imageSize) {
                    uint32_t k4 = 0;
                    std::memcpy(&k4, newBase + b, 4);
                    bySeed4[k4].push_back(static_cast<uint32_t>(j));
                }
            }
            const auto aobOkC = [&](const AobInfo& inf, uint32_t at) -> bool {
                if (inf.bodySize < 8) return false;
                if (inf.dataOffset + static_cast<size_t>(inf.bodySize) * 2 > g_aobData.size()) return false;
                if (static_cast<uint64_t>(at) + inf.bodySize > imageSize) return false;
                const uint8_t* body = g_aobData.data() + inf.dataOffset;
                const uint8_t* mask = body + inf.bodySize;
                for (size_t k = 0; k < inf.bodySize; ++k) {
                    if (mask[k] && newBase[at + k] != body[k]) return false;
                }
                return true;
            };
            std::vector<uint32_t> callBuf;
            const auto callsOf = [&](uint32_t rva, uint32_t size) {
                callBuf.clear();
                const uint64_t lim = static_cast<uint64_t>(rva) + size;
                for (uint64_t va = rva; va + 5 <= lim && va + 5 <= imageSize; ++va) {
                    if (newBase[va] != 0xE8) continue;
                    int32_t rel = 0;
                    std::memcpy(&rel, newBase + va + 1, 4);
                    const int64_t t2 = static_cast<int64_t>(va) + 5 + rel;
                    if (t2 <= 0 || t2 >= static_cast<int64_t>(imageSize)) continue;
                    callBuf.push_back(static_cast<uint32_t>(t2));
                }
            };
            size_t picked = 0, tieLeft = 0;
            for (size_t i = 0; i < oldTable.size(); ++i) {
                const bool isFill = (mapping[i] != kUnmatched && i < g_lastConf.size() && g_lastConf[i] == 3);
                if (mapping[i] != kUnmatched && !isFill) continue;
                const uint32_t oldRva = oldTable[i].begin_rva;
                const auto ita = g_aobByRva.find(oldRva);
                if (ita == g_aobByRva.end()) continue;
                const AobInfo& info = ita->second;
                if (info.viceCount == 0 || info.bodySize < 8) continue;
                if (isFill && aobOkC(info, newTable[mapping[i]].begin_rva)) continue;
                std::vector<uint32_t> oldCallees;
                // 位置约束：(第几条 call, 该 callee 在新映像里的地址)。
                // 只收"callee 已经映射上（强/中）"的调用——没映射的没法译。
                std::vector<std::pair<uint32_t, uint32_t>> wantPos;
                for (uint32_t v = 0; v < info.viceCount; ++v) {
                    const uint32_t vOff = info.viceOffset + v * 2;
                    if (vOff + 1 >= g_viceData.size()) break;
                    const uint32_t raw = g_viceData[vOff];
                    if (raw & 0x80000000u) continue;              // lea 不算调用
                    const uint32_t calleeIdx = g_viceData[vOff + 1];
                    if (calleeIdx >= g_aobOrder.size()) continue;
                    const uint32_t oc = g_aobOrder[calleeIdx];
                    oldCallees.push_back(oc);
                    const auto fIt = fwd.find(oc);
                    if (fIt != fwd.end() && raw != 0) wantPos.emplace_back(raw, fIt->second);
                }
                if (oldCallees.empty()) continue;
                const uint8_t* head = newBase + oldRva;   // 旧版开头 8 字节当种子
                uint64_t seed = 0;
                std::memcpy(&seed, head, 8);
                (void)seed;
                // 旧版字节要从旧映像读 —— 这里没有旧映像，改用容器 AOB 的前 8 字节必配段做种子
                const uint8_t* body = g_aobData.data() + info.dataOffset;
                const uint8_t* mask = body + info.bodySize;
                size_t seedOff = 0, seedLen = 0, run = 0, runStart = 0;
                for (size_t k = 0; k < info.bodySize; ++k) {
                    if (mask[k]) {
                        if (run == 0) runStart = k;
                        if (++run > seedLen) { seedLen = run; seedOff = runStart; }
                    } else {
                        run = 0;
                    }
                }
                const std::vector<uint32_t>* candidates = nullptr;
                if (seedLen >= 8) {
                    uint64_t seed2 = 0;
                    std::memcpy(&seed2, body + seedOff, 8);
                    const auto it8 = bySeed.find(seed2);
                    if (it8 != bySeed.end()) candidates = &it8->second;
                }
                if (candidates == nullptr) {
                    // 掩码里没有 8 字节连续必配段：退到 4 字节种子
                    size_t off4 = SIZE_MAX;
                    for (size_t k = 0; k + 4 <= info.bodySize; ++k) {
                        if (mask[k] && mask[k+1] && mask[k+2] && mask[k+3]) { off4 = k; break; }
                    }
                    if (off4 == SIZE_MAX) continue;
                    uint32_t seed4 = 0;
                    std::memcpy(&seed4, body + off4, 4);
                    const auto it4 = bySeed4.find(seed4);
                    if (it4 == bySeed4.end()) continue;
                    candidates = &it4->second;
                }
                const auto& candList = *candidates;
                long best = -1;
                size_t bestScore = 0, ties = 0;
                // 位置精确匹配优先：候选的第 k 条 E8 必须正好等于"旧侧第 k 条 call
                // 指向的那个 callee 的新地址"。AOB 已经筛过一遍候选，这里再用调用位置
                // 收敛一次——比"集合交集打分"强得多，打分在同类函数之间必然并列。
                long posPick = -1;
                size_t posCount = 0;
                for (uint32_t j : candList) {
                    if (!aobOkC(info, newTable[j].begin_rva)) continue;
                    callsOf(newTable[j].begin_rva, newTable[j].size);
                    // 至少两条位置约束才认。一条的区分度接近于零——大量函数都调用
                    // 同一批热点函数，实测只留一条时错配率从 11% 涨到 47%。
                    if (wantPos.size() >= 2) {
                        bool posOk = true;
                        for (const auto& w : wantPos) {
                            if (w.first == 0 || w.first > callBuf.size() ||
                                callBuf[w.first - 1] != w.second) { posOk = false; break; }
                        }
                        if (posOk) {
                            posPick = static_cast<long>(j);
                            if (++posCount > 1) break;
                        }
                    }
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
                if (posCount == 1) {
                    mapping[i] = static_cast<uint32_t>(posPick);
                    if (i < g_lastConf.size()) g_lastConf[i] = 2;
                    ++picked;
                    continue;
                }
                if (posCount > 1) { ++tieLeft; continue; }   // 位置也对不出唯一 -> 放弃
                if (best < 0 || bestScore == 0) continue;
                if (ties != 1) { ++tieLeft; continue; }
                mapping[i] = static_cast<uint32_t>(best);
                if (i < g_lastConf.size()) g_lastConf[i] = 2;
                ++picked;
            }
            if (picked != 0 || tieLeft != 0) {
                Logger::Log("SymbolMatch: callee-pick %zu, ambiguous %zu", picked, tieLeft);
            }
        }

        // vtable 定位：最后一步。它依赖注入点（mapping）与叶子表都已稳定。
        const auto vtableMap = BuildVtableMap(vtables, oldTable, mapping, newTable, leafMap,
            newBase, imageSize, ptrBase);
        for (const auto& kv : vtableMap) {
            if (leafMap.emplace(kv.first, kv.second).second) g_leafConf.emplace(kv.first, 2);
        }
    }


    // 唯一性收口：一个新函数只能被一个旧函数占用。
    // 各阶段的赋值点都是"能定位就写"，没有统一的 1:1 检查，于是两个旧函数会写进同一个
    // 新函数（实测 GameCore 42 个槽）。典型后果：旧 operator>> 与 operator<< 都指向
    // 同一个新函数——前者对、后者覆盖写入，而没有任何阶段再纠正。
    {
        std::unordered_map<uint32_t, std::vector<size_t>> owners;
        owners.reserve(newTable.size());
        for (size_t i = 0; i < mapping.size(); ++i) {
            if (mapping[i] != kUnmatched) owners[mapping[i]].push_back(i);
        }
        // 旧侧被调集合（来自容器 vices），用于同强度时的裁决
        std::vector<uint32_t> callBuf;
        const auto callTargets = [&](uint32_t rva, uint32_t size) {
            callBuf.clear();
            const uint64_t lim = static_cast<uint64_t>(rva) + size;
            for (uint64_t va = rva; va + 5 <= lim && va + 5 <= imageSize; ++va) {
                if (newBase[va] != 0xE8) continue;
                int32_t rel = 0;
                std::memcpy(&rel, newBase + va + 1, 4);
                const int64_t t2 = static_cast<int64_t>(va) + 5 + rel;
                if (t2 <= 0 || t2 >= static_cast<int64_t>(imageSize)) continue;
                callBuf.push_back(static_cast<uint32_t>(t2));
            }
        };
        std::unordered_map<uint32_t, uint32_t> inv;
        inv.reserve(newTable.size() * 2);
        for (size_t i = 0; i < oldTable.size(); ++i) {
            if (mapping[i] == kUnmatched) continue;
            if (i < g_lastConf.size() && g_lastConf[i] == 3) continue;
            inv.emplace(newTable[mapping[i]].begin_rva, oldTable[i].begin_rva);
        }
        size_t dupSlots = 0, released = 0;
        for (auto& kv : owners) {
            if (kv.second.size() < 2) continue;
            ++dupSlots;
            int bestConf = 99; size_t bestScore = 0; long bestOld = -1; int bestCount = 0;
            for (size_t oi : kv.second) {
                const int c2 = (oi < g_lastConf.size()) ? g_lastConf[oi] : 0;
                size_t score = 0;
                const auto ita = g_aobByRva.find(oldTable[oi].begin_rva);
                if (ita != g_aobByRva.end() && ita->second.viceCount != 0) {
                    std::unordered_set<uint32_t> oc2;
                    for (uint32_t v = 0; v < ita->second.viceCount; ++v) {
                        const uint32_t vOff = ita->second.viceOffset + v * 2;
                        if (vOff + 1 >= g_viceData.size()) break;
                        if (g_viceData[vOff] & 0x80000000u) continue;
                        const uint32_t ci2 = g_viceData[vOff + 1];
                        if (ci2 < g_aobOrder.size()) oc2.insert(g_aobOrder[ci2]);
                    }
                    if (!oc2.empty()) {
                        callTargets(newTable[kv.first].begin_rva, newTable[kv.first].size);
                        for (uint32_t t2 : callBuf) {
                            const auto itx = inv.find(t2);
                            if (itx != inv.end() && oc2.count(itx->second)) ++score;
                        }
                    }
                }
                const bool better = (c2 < bestConf) || (c2 == bestConf && score > bestScore);
                if (better) { bestConf = c2; bestScore = score; bestOld = static_cast<long>(oi); bestCount = 1; }
                else if (c2 == bestConf && score == bestScore) { ++bestCount; }
            }
            if (bestCount > 1 && bestScore == 0) {
                for (size_t oi : kv.second) {
                    mapping[oi] = kUnmatched;
                    if (oi < g_lastConf.size()) g_lastConf[oi] = 0;
                    ++released;
                }
                continue;
            }
            for (size_t oi : kv.second) {
                if (static_cast<long>(oi) == bestOld) continue;
                mapping[oi] = kUnmatched;
                if (oi < g_lastConf.size()) g_lastConf[oi] = 0;
                ++released;
            }
        }
        // leafMap 与 mapping 去重（两边可能指向同一个新函数）
        //
        // 规则：**pdata 映射优先**。叶子（没有 .pdata 条目）不该映射到某个 pdata 函数的
        // 起点上——真出现了，说明这条叶子证据本身错了，丢掉它是正确的。
        // 曾经试过"按置信度跨域裁决"（叶子 conf 比 mapping 小就顶掉 mapping），结果
        // 每个映像都顶掉一万多条 pdata 映射（DX11 45,974 → 27,705），而 g_lastConf 里
        // 的 3 是段内插值（实测矛盾率 0.085%）、g_leafConf 的 2 是 AOB，两个数字不可比。
        {
            std::unordered_set<uint32_t> usedT;
            usedT.reserve(newTable.size());
            for (size_t i = 0; i < mapping.size(); ++i) {
                if (mapping[i] != kUnmatched) usedT.insert(newTable[mapping[i]].begin_rva);
            }
            std::unordered_set<uint32_t> seenT;
            size_t dropL = 0;
            for (auto it = leafMap.begin(); it != leafMap.end();) {
                if (usedT.count(it->second) || !seenT.insert(it->second).second) {
                    it = leafMap.erase(it);
                    ++dropL;
                } else {
                    ++it;
                }
            }
            if (dropL != 0) Logger::Log("SymbolMatch: leafMap dedupe %zu", dropL);
        }
        if (dupSlots != 0) {
            Logger::Log("SymbolMatch: uniq dup-slots %zu, released %zu", dupSlots, released);
        }
    }

    // 内容证据全部跑完：让内容证据覆盖位置插值的结果（插值看不见 leafMap）。
    // 试过把它挪到收口之前（与离线同序），实测反而少 37 条、dup-slots 从 23 涨到 57，
    // 所以保持"先收口、再覆盖"。
    {
        const size_t over = ReconcileContentOverFill(oldTable, newTable, mapping, g_lastConf, leafMap);
        if (over != 0) {
            Logger::Log("SymbolMatch: content-over-position %zu", over);
        }
        g_gapSegs.clear();
        g_deferFill = false;
    }

    // 走到这里线程仍是挂起状态（不恢复，进程马上退出）。写缓存是纯文件 I/O，
    // 不需要其他线程配合。日志此时仍在缓冲里，flush 见函数末尾。

    {
        size_t strong = 0, mid = 0;
        for (const auto& kv : g_leafConf) (kv.second == 1 ? strong : mid)++;
        if (!g_leafConf.empty()) {
            Logger::Log("SymbolMatch: leaf confidence strong=%zu mid=%zu (total leaf=%zu)",
                strong, mid, leafMap.size());
        }
    }

    size_t matched = 0;
    for (uint32_t v : mapping) if (v != kUnmatched) ++matched;
    if (matched == 0) {
        Logger::Error("SymbolMatch: BuildNewTable: zero matches - correction unavailable");
        return false;
    }
    // 未匹配分类：光知道"匹配率 98%"没法改进，得知道那 2% 长什么样。
    // 新侧头哈希要现算（headHashByRva 只有旧侧），成本不高但这里先只按"手上还有什么
    // 证据"和尺寸分桶——够判断下一刀往哪切。
    {
        size_t miss = 0, withHead = 0, withAob = 0, noEvidence = 0;
        size_t sz16 = 0, sz32 = 0, sz64 = 0, sz128 = 0, szBig = 0;
        for (size_t i = 0; i < mapping.size(); ++i) {
            if (mapping[i] != kUnmatched) continue;
            ++miss;
            const PdataSig& oe = oldTable[i];
            const bool hasHead = headHashByRva.find(oe.begin_rva) != headHashByRva.end();
            const auto aobIt = g_aobByRva.find(oe.begin_rva);
            const bool hasAob = (aobIt != g_aobByRva.end() && aobIt->second.bodySize != 0);
            if (hasHead) ++withHead;
            if (hasAob) ++withAob;
            if (!hasHead && !hasAob) ++noEvidence;
            const uint32_t s = oe.size;
            if (s < 16) ++sz16;
            else if (s < 32) ++sz32;
            else if (s < 64) ++sz64;
            else if (s < 128) ++sz128;
            else ++szBig;
        }
        Logger::Log("SymbolMatch: [unmatched] %zu 条：有头哈希 %zu、有 AOB %zu、两者都无 %zu",
            miss, withHead, withAob, noEvidence);
        Logger::Log("SymbolMatch: [unmatched] 尺寸分布: <16:%zu  16-32:%zu  32-64:%zu  "
                    "64-128:%zu  >=128:%zu",
            sz16, sz32, sz64, sz128, szBig);
    }

    // 完整匹配率：按旧版 function 符号集合统计，不是 mapping 条目数。
    // 这才能直接和离线 matchmode 的“总体 / pdata / 叶子”三项对齐。
    {
        size_t funcs = 0, pdataDen = 0, pdataHit = 0;
        size_t leafDen = 0, leafHit = 0, unionHit = 0;
        for (const Symbol& sym : g_symbols) {
            if (sym.kind != 0) continue;
            ++funcs;
            const auto it2 = std::lower_bound(oldTable.begin(), oldTable.end(), sym.old_rva,
                [](const PdataSig& s, uint32_t v) { return s.begin_rva < v; });
            const bool isPdata = (it2 != oldTable.end() && it2->begin_rva == sym.old_rva);
            const size_t pidx = static_cast<size_t>(it2 - oldTable.begin());
            bool pdataMatch = isPdata && pidx < mapping.size() && mapping[pidx] != kUnmatched;
            bool leafMatch = (leafMap.find(sym.old_rva) != leafMap.end());
            if (identical) {
                // 同版本：所有函数都按原 RVA 恒等解析，叶子不需要 leafMap。
                pdataMatch = isPdata;
                leafMatch = !isPdata;
            }
            if (isPdata) {
                ++pdataDen;
                if (pdataMatch) ++pdataHit;
            } else {
                ++leafDen;
                if (leafMatch) ++leafHit;
            }
            if (pdataMatch || leafMatch) ++unionHit;
        }
        auto pct = [](size_t hit, size_t den) -> double {
            return den == 0 ? 0.0 : (100.0 * static_cast<double>(hit) / static_cast<double>(den));
        };
        Logger::Log("SymbolMatch: [coverage] image=%u functions=%zu matched=%zu (%.2f%%), "
                    "pdata=%zu/%zu (%.2f%%), leaf=%zu/%zu (%.2f%%)%s",
            imageId, funcs, unionHit, pct(unionHit, funcs),
            pdataHit, pdataDen, pct(pdataHit, pdataDen),
            leafHit, leafDen, pct(leafHit, leafDen),
            identical ? " identity" : "");
    }

    // 调试用：把最终映射导成与 tools/matchmode.cpp 的 --dump 相同格式，便于逐条
    // diff 离线镜像与运行时的差异。用**标志文件**而不是环境变量：游戏启动后可能
    // 重新 spawn 自己（权限提升），环境变量会丢；文件不会。
    //   建 %TEMP%\civ6_dump.flag  -> 打开 dump
    {
        wchar_t tmpDir[MAX_PATH]{};
        const bool wantDump = (GetTempPathW(MAX_PATH, tmpDir) != 0) &&
            (GetFileAttributesW((std::wstring(tmpDir) + L"civ6_dump.flag").c_str())
                != INVALID_FILE_ATTRIBUTES);
        if (wantDump) {
            const std::wstring outPath = std::wstring(tmpDir) + L"civ6_symdump." +
                std::to_wstring(imageId) + L".tsv";
            FILE* fp = _wfopen(outPath.c_str(), L"w");
            if (fp != nullptr) {
                std::fprintf(fp, "# image=%u old_rva\tnew_rva\tconf(1=strong 2=mid 3=low)\n",
                    static_cast<unsigned>(imageId));
                for (size_t i = 0; i < mapping.size(); ++i) {
                    if (mapping[i] == kUnmatched || mapping[i] >= newTable.size()) continue;
                    const int c = (i < g_lastConf.size()) ? g_lastConf[i] : 3;
                    std::fprintf(fp, "%u\t0x%X\t0x%X\t%d\n",
                        static_cast<unsigned>(imageId), oldTable[i].begin_rva,
                        newTable[mapping[i]].begin_rva, c);
                }
                std::fclose(fp);
                Logger::Log("SymbolMatch: dump written %ls", outPath.c_str());
            }
        }
    }

    if (!fromCache && !pendingCachePath.empty()) {
        if (SaveCache(pendingCachePath, fingerprint, g_oldFingerprint, timeDateStamp, mapping,
                g_lastConf, leafMap, g_leafConf)) {
            Logger::Log("SymbolMatch: cache saved entries=%zu leaf=%zu", matched, leafMap.size());
        } else {
            Logger::Error("SymbolMatch: cache save failed (non-fatal)");
        }
    }

    const size_t newCount = newTable.size();
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        g_newPdata = std::move(newTable);
        g_map = std::move(mapping);
        g_leafMap = std::move(leafMap);
        g_identical = identical;
        g_tableReady = true;
    }
    const double totalMs = std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now() - tMatch0).count();
    Logger::Log("SymbolMatch: table ready old=%zu new=%zu matched=%zu%s took=%.1f ms",
        oldTable.size(), newCount, matched, fromCache ? " (from cache)" : "", totalMs);
    return true;
}

// 把构建用 globals 搬回对应上下文（构建正常结束或异常退出都必须执行——否则该模块的
// old pdata/符号表永久丢失）。按 imageId 重新查表，不跨放锁窗口持有裸指针。
static void RestoreContextFromGlobals(uint32_t imageId) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_contexts.find(imageId);
    if (it != g_contexts.end()) {
        ContextState& ctx = it->second;
        ctx.oldPdata = std::move(g_oldPdata);
        ctx.symbols = std::move(g_symbols);
        ctx.vtableSlots = std::move(g_vtableSlots);
        ctx.nameArena = std::move(g_nameArena);
        ctx.byDemangled = std::move(g_byDemangled);
        ctx.byMangled = std::move(g_byMangled);
        ctx.headHashByRva = std::move(g_headHashByRva);
        ctx.aobData = std::move(g_aobData);
        ctx.aobByRva = std::move(g_aobByRva);
        ctx.stringArena = std::move(g_stringArena);
        ctx.stringOffsets = std::move(g_stringOffsets);
        ctx.strRefData = std::move(g_strRefData);
        ctx.viceData = std::move(g_viceData);
        ctx.aobOrder = std::move(g_aobOrder);
        ctx.oldFingerprint = g_oldFingerprint;
        ctx.baseSizeOfImage = g_baseSizeOfImage;
        ctx.baseTimeDateStamp = g_baseTimeDateStamp;
        ctx.leafMap = std::move(g_leafMap);
        ctx.newBase = g_newBase;
        ctx.newPdata = std::move(g_newPdata);
        ctx.map = std::move(g_map);
        ctx.identical = g_identical;
        ctx.tableReady = g_tableReady;

        // 建摊平查询表（只在跨版本时有用；恒等映射直接返回原 RVA）。
        ctx.flatMap.clear();
        if (!ctx.identical && ctx.newBase != 0 && ctx.tableReady) {
            ctx.flatMap.reserve(ctx.map.size() + ctx.leafMap.size());
            size_t rejected = 0;
            const uint8_t* nb = reinterpret_cast<const uint8_t*>(ctx.newBase);
            for (size_t i = 0; i < ctx.map.size() && i < ctx.oldPdata.size(); ++i) {
                const uint32_t ni = ctx.map[i];
                if (ni == kUnmatched || ni >= ctx.newPdata.size()) continue;
                const uint32_t orva = ctx.oldPdata[i].begin_rva;
                const uint32_t nrva = ctx.newPdata[ni].begin_rva;
                if (nrva >= ctx.baseSizeOfImage) continue;
                if (!VerifyMappedByAob(ctx.aobData, ctx.aobByRva, orva, nb + nrva,
                        ctx.baseSizeOfImage - nrva)) {
                    // 字节确认不过：必须把**原表**里的这条也抹掉。
                    // 只跳过 flatMap 是不够的 —— CorrectRvaLocked 快表未命中后会回落到
                    // CorrectRvaInTables(ctx.map)，那里仍会返回这条未经确认的映射。
                    ctx.map[i] = kUnmatched;
                    ++rejected;
                    continue;
                }
                ctx.flatMap.emplace(orva, nrva);
            }
            for (const auto& kv : ctx.leafMap) ctx.flatMap.emplace(kv.first, kv.second);
            Logger::Log("SymbolMatch: flat map ready entries=%zu (pdata %zu, rejected %zu + leaf %zu)",
                ctx.flatMap.size(), ctx.map.size() - rejected, rejected, ctx.leafMap.size());
        }
    }
    g_loaded = false;
}

// 内核：imageBase 指向"RVA 布局"的映像字节——可以是已加载模块，也可以是
// MapImageFromFile 铺出来的磁盘视图。两条路径走完全相同的管线。
static bool BuildNewTableFromBase(uint32_t imageId, const uint8_t* imageBase, bool fromDisk) {
    // 跨版本匹配期间会弹一个无关闭按钮的提示窗（见 MatchSplash）。这里用 RAII 收尾：
    // 无论从哪条路径返回都关掉，不会留一个卡在屏幕上的窗口。没 Show 过时 Close 是空操作。
    struct SplashGuard {
        ~SplashGuard() { MatchSplash::Close(); }
    } splashGuard;

    // 见 g_buildMutex：构建把上下文数据 move 进进程级 globals，必须与其它构建/解析串行。
    std::lock_guard<std::mutex> buildLock(g_buildMutex);
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        const auto it = g_contexts.find(imageId);
        if (it == g_contexts.end() || !it->second.loaded) {
            Logger::Log("SymbolMatch: BuildNewTable: no context for image=%u", imageId);
            return false;
        }
        ContextState& ctx = it->second;
        // 构建期间该上下文不可用：显式清掉"上次可用"的结论，避免并发 CorrectRva 在同一
        // imageId 上读到过期的恒等映射（铁律：拿不准就返回 0，不猜）。
        ctx.tableReady = false;
        ctx.identical = false;
        ctx.buildAttempted = true;   // 本次会话已尝试建表（成败由后续 tableReady 体现）
        // 上下文 -> 构建用 globals（move，构建完再搬回）
        g_oldPdata = std::move(ctx.oldPdata);
        g_symbols = std::move(ctx.symbols);
        g_vtableSlots = std::move(ctx.vtableSlots);
        g_byDemangled = std::move(ctx.byDemangled);
        g_byMangled = std::move(ctx.byMangled);
        g_headHashByRva = std::move(ctx.headHashByRva);
        g_aobData = std::move(ctx.aobData);
        g_aobByRva = std::move(ctx.aobByRva);
        // vice 表与 AOB 顺序必须一起搬进全局：VerifyVices / RecoverByCallers /
        // RecoverByCalleePropagation 都读 g_viceData / g_aobOrder。此前解析时被 move 进
        // ctx 后就再没搬回来，三个基于 vices 的阶段全在空数据上跑。
        g_viceData = std::move(ctx.viceData);
        g_aobOrder = std::move(ctx.aobOrder);
        g_nameArena = std::move(ctx.nameArena);
        g_stringArena = std::move(ctx.stringArena);
        g_stringOffsets = std::move(ctx.stringOffsets);
        g_strRefData = std::move(ctx.strRefData);
        g_oldFingerprint = ctx.oldFingerprint;
        g_baseSizeOfImage = ctx.baseSizeOfImage;
        g_baseTimeDateStamp = ctx.baseTimeDateStamp;
        g_loaded = ctx.loaded;
        g_identical = false;
        g_leafMap.clear();
        g_newPdata.clear();
        g_map.clear();
        // g_lastConf 只有 AlignTables 会赋值；缓存命中时不跑 AlignTables，若不清就会
        // 留着**上一个模块**的置信度数组，后续 VerifyVices / callee-pick / 收口 /
        // Reconcile 全都拿别的模块的证据强度做判断（长度差一截，还不越界，静默错）。
        g_lastConf.clear();
        // g_leafConf 同样是"旧 RVA -> 置信度"，不清会跨模块累加（DX11 30,123 →
        // DX12 35,526 → GameCore 71,253，而 leafMap 只有几千条）。
        g_leafConf.clear();
        g_tableReady = false;
    }

    // RAII：BuildNewTableImpl 中途抛异常（例如畸形 sidecar 触发大分配）也必须把数据搬回
    // 上下文，否则该模块的 old pdata/符号表永久丢失。
    struct RestoreGuard {
        uint32_t imageId;
        ~RestoreGuard() { RestoreContextFromGlobals(imageId); }
    } restoreGuard{ imageId };

    bool ok = false;
    try {
        ok = BuildNewTableImpl(imageId, imageBase, 0, fromDisk);
    } catch (...) {
        // 保持 fail-closed：解析/对齐抛异常 = 该映像不做矫正（调用方按未命中处理）。
        Logger::Error("SymbolMatch: BuildNewTable exception for image=%u",
            static_cast<unsigned>(imageId));
        ok = false;
    }
    return ok;
}

// 磁盘映像视图：按"节表 -> RVA"铺成与加载器映射后一致的布局。
//
// 为什么不用已加载模块：MinHook 会把被 hook 的函数入口改成 5 字节 jmp，其他 mod 也可能
// 打补丁；拿这种内存去算 AOB/头哈希，扫到的已经不是原版字节。文件永远干净。
static bool MapImageFromFile(const wchar_t* path, std::vector<uint8_t>& outView) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;
    std::vector<uint8_t> raw;
    bool ok = false;
    LARGE_INTEGER li{};
    do {
        if (!GetFileSizeEx(f, &li) || li.QuadPart <= 0 || li.QuadPart > (1LL << 30)) break;
        raw.resize(static_cast<size_t>(li.QuadPart));
        DWORD read = 0;
        if (!ReadFile(f, raw.data(), static_cast<DWORD>(raw.size()), &read, nullptr) ||
            read != raw.size()) break;
        if (raw.size() < sizeof(IMAGE_DOS_HEADER)) break;
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) break;
        const size_t ntOff = static_cast<size_t>(dos->e_lfanew);
        if (ntOff + sizeof(IMAGE_NT_HEADERS) > raw.size()) break;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(raw.data() + ntOff);
        if (nt->Signature != IMAGE_NT_SIGNATURE) break;
        const uint32_t sizeOfImage = nt->OptionalHeader.SizeOfImage;
        const uint32_t sizeOfHeaders = nt->OptionalHeader.SizeOfHeaders;
        if (sizeOfImage == 0 || sizeOfImage > (256u << 20)) break;
        if (sizeOfHeaders > raw.size() || sizeOfHeaders > sizeOfImage) break;
        outView.assign(sizeOfImage, 0);
        std::memcpy(outView.data(), raw.data(), sizeOfHeaders);
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        bool bad = false;
        for (unsigned i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            const IMAGE_SECTION_HEADER& s = sec[i];
            if (s.PointerToRawData == 0 || s.SizeOfRawData == 0) continue;
            if (static_cast<uint64_t>(s.PointerToRawData) + s.SizeOfRawData > raw.size()) { bad = true; break; }
            const uint32_t virt = s.Misc.VirtualSize != 0 ? s.Misc.VirtualSize : s.SizeOfRawData;
            if (static_cast<uint64_t>(s.VirtualAddress) + virt > sizeOfImage) { bad = true; break; }
            const uint32_t n = virt < s.SizeOfRawData ? virt : s.SizeOfRawData;
            std::memcpy(outView.data() + s.VirtualAddress, raw.data() + s.PointerToRawData, n);
        }
        if (bad) { outView.clear(); break; }
        ok = true;
    } while (false);
    CloseHandle(f);
    return ok;
}

// 建表时那份磁盘映像的 PE 身份，供 MatchesDiskBuild 校验
struct DiskBuildId { uint32_t sizeOfImage = 0; uint32_t timeDateStamp = 0; };
static std::unordered_map<uint32_t, DiskBuildId> g_diskBuilds;

bool BuildNewTableFromFile(uint32_t imageId, const wchar_t* path) {
    if (path == nullptr) return false;
    // 恒等构建快路径：仅读前 16 KiB PE 头比对 (NormalizedSizeOfImage, TimeDateStamp)。
    // 命中时直接确认恒等映射，避免把 266.5 MB 的 DX12 / 57.5 MB 的 DX11 整文件读入内存。
    {
        uint32_t rawSz = 0, normSz = 0, ts = 0;
        if (ReadPeIdentityFromFile(path, rawSz, normSz, ts)) {
            std::lock_guard<std::mutex> lock(g_mutex);
            g_diskBuilds[imageId].sizeOfImage = rawSz;
            g_diskBuilds[imageId].timeDateStamp = ts;
            auto it = g_contexts.find(imageId);
            if (it != g_contexts.end() && it->second.loaded &&
                it->second.baseSizeOfImage != 0 && it->second.baseTimeDateStamp != 0 &&
                normSz == it->second.baseSizeOfImage && ts == it->second.baseTimeDateStamp) {
                ContextState& ctx = it->second;
                ctx.identical = true;
                ctx.tableReady = true;
                ctx.buildAttempted = true;
                ctx.newBase = 0;
                Logger::Log("SymbolMatch: identical PE header fast-path for image=%u (size=0x%08X ts=0x%08X; 0 MB mapped)",
                    static_cast<unsigned>(imageId), normSz, ts);
                return true;
            }
        }
    }
    // 跨版本构建回退路径：映射完整磁盘映像走 pdata/AOB 对齐管线。
    std::vector<uint8_t> view;
    if (!MapImageFromFile(path, view)) {
        Logger::Log("SymbolMatch: cannot map image file for image=%u (skip)",
            static_cast<unsigned>(imageId));
        return false;
    }
    // 记下这份磁盘映像的 PE 身份（进对局时用来确认加载的是同一份文件）
    {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(view.data());
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(
            view.data() + (dos->e_magic == IMAGE_DOS_SIGNATURE ? dos->e_lfanew : 0));
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && nt->Signature == IMAGE_NT_SIGNATURE) {
            std::lock_guard<std::mutex> lock(g_mutex);
            g_diskBuilds[imageId].sizeOfImage = nt->OptionalHeader.SizeOfImage;
            g_diskBuilds[imageId].timeDateStamp = nt->FileHeader.TimeDateStamp;
        }
    }
    const uint8_t* base = view.data();

    Logger::Log("SymbolMatch: building from disk image=%u bytes=%zu (transient view)",
        static_cast<unsigned>(imageId), view.size());
    const bool ok = BuildNewTableFromBase(imageId, base, /*fromDisk=*/true);
    {
        std::lock_guard<std::mutex> lock(g_mutex);
        auto it = g_contexts.find(imageId);
        if (it != g_contexts.end()) {
            it->second.newBase = 0;  // 视图即将释放，避免悬垂指针
        }
    }
    return ok;
}

void CompactAfterInit(uint32_t activeExeImageId) {
    std::lock_guard<std::mutex> lock(g_mutex);
    // 1) 移除当前进程用不到的另一套 DX 变体上下文（节省 ~40-80 MB 符号/哈希表内存）
    const uint32_t unusedExe = (activeExeImageId == kHookImageExeDx11) ? kHookImageExeDx12
                             : (activeExeImageId == kHookImageExeDx12) ? kHookImageExeDx11
                             : 0u;
    size_t droppedContexts = 0;
    if (unusedExe != 0u) {
        droppedContexts = g_contexts.erase(unusedExe);
    }

    // 2) 释放已建表上下文中仅用于跨版本匹配阶段的缓冲，保留查询与崩溃栈所需字段
    size_t freedAobBytes = 0;
    size_t compactedContexts = 0;
    for (auto& kv : g_contexts) {
        ContextState& ctx = kv.second;
        if (!ctx.tableReady) continue;
        freedAobBytes += ctx.aobData.capacity()
                       + ctx.viceData.capacity() * sizeof(uint32_t)
                       + ctx.aobOrder.capacity() * sizeof(uint32_t)
                       + ctx.stringArena.capacity()
                       + ctx.stringOffsets.capacity() * sizeof(uint32_t)
                       + ctx.strRefData.capacity() * sizeof(uint32_t);
        std::vector<uint8_t>().swap(ctx.aobData);
        std::unordered_map<uint32_t, AobInfo>().swap(ctx.aobByRva);
        std::vector<uint32_t>().swap(ctx.viceData);
        std::vector<uint32_t>().swap(ctx.aobOrder);
        std::unordered_map<uint32_t, uint64_t>().swap(ctx.headHashByRva);
        std::vector<char>().swap(ctx.stringArena);
        std::vector<uint32_t>().swap(ctx.stringOffsets);
        std::vector<uint32_t>().swap(ctx.strRefData);
        ctx.newBase = 0;
        if (ctx.identical) {
            // 恒等构建下 CorrectRvaLocked 直接返回 oldRva，不再查 pdata/map/flatMap
            freedAobBytes += (ctx.oldPdata.capacity() + ctx.newPdata.capacity()) * sizeof(PdataSig)
                           + ctx.map.capacity() * sizeof(uint32_t);
            std::vector<PdataSig>().swap(ctx.oldPdata);
            std::vector<PdataSig>().swap(ctx.newPdata);
            std::vector<uint32_t>().swap(ctx.map);
            std::unordered_map<uint32_t, uint32_t>().swap(ctx.leafMap);
            std::unordered_map<uint32_t, uint32_t>().swap(ctx.flatMap);
        }
        ++compactedContexts;
    }

    // 同时清掉全局暂存容器容量
    std::vector<PdataSig>().swap(g_oldPdata);
    std::vector<Symbol>().swap(g_symbols);
    std::vector<VtableSlot>().swap(g_vtableSlots);
    std::vector<char>().swap(g_nameArena);
    std::vector<char>().swap(g_stringArena);
    std::vector<uint32_t>().swap(g_stringOffsets);
    std::vector<uint32_t>().swap(g_strRefData);
    NameIndex().swap(g_byDemangled);
    NameIndex().swap(g_byMangled);
    std::vector<PdataSig>().swap(g_newPdata);
    std::vector<uint32_t>().swap(g_map);
    std::vector<uint8_t>().swap(g_aobData);
    std::unordered_map<uint32_t, AobInfo>().swap(g_aobByRva);
    std::vector<uint32_t>().swap(g_viceData);
    std::vector<uint32_t>().swap(g_aobOrder);
    std::unordered_map<uint32_t, uint64_t>().swap(g_headHashByRva);
    std::unordered_map<uint32_t, uint32_t>().swap(g_leafMap);
    std::unordered_map<uint32_t, uint8_t>().swap(g_leafConf);

    Logger::Log("SymbolMatch: compacted memory (droppedUnusedExe=%zu compacted=%zu freedBuffers=%.1f MB)",
        droppedContexts, compactedContexts, static_cast<double>(freedAobBytes) / (1024.0 * 1024.0));
}

// 对外：已加载模块（旧入口，保留给现有调用点）
bool BuildNewTable(uint32_t imageId, HMODULE target) {
    if (!target) return false;
    return BuildNewTableFromBase(imageId, reinterpret_cast<const uint8_t*>(target),
        /*fromDisk=*/false);
}

bool ConsumeComputedCrossVersion() {
    return g_computedCrossVersion.exchange(false, std::memory_order_acq_rel);
}

bool MatchesDiskBuild(uint32_t imageId, uint32_t sizeOfImage, uint32_t timeDateStamp) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_diskBuilds.find(imageId);
    if (it == g_diskBuilds.end()) return false;
    return it->second.sizeOfImage == sizeOfImage && it->second.timeDateStamp == timeDateStamp;
}

void InvalidateContext(uint32_t imageId) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_contexts.find(imageId);
    if (it == g_contexts.end()) return;
    ContextState& ctx = it->second;
    ctx.flatMap.clear();
    ctx.map.clear();
    ctx.leafMap.clear();
    ctx.tableReady = false;
    ctx.identical = false;
    Logger::Error("SymbolMatch: image=%u 的矫正表已作废（加载的模块与建表映像不符）",
        static_cast<unsigned>(imageId));
}

bool HasContext(uint32_t imageId) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_contexts.find(imageId);
    return it != g_contexts.end() && it->second.loaded;
}

uintptr_t CorrectRva(uint32_t imageId, uintptr_t oldRva) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_contexts.find(imageId);
    if (it == g_contexts.end()) return 0;
    return CorrectRvaLocked(it->second, oldRva);
}

uintptr_t CorrectByName(uint32_t imageId, const char* name) {
    if (!name || !*name) return 0;
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_contexts.find(imageId);
    if (it == g_contexts.end()) return 0;
    const ContextState& ctx = it->second;
    size_t symIdx = FindInNameIndex(ctx.byDemangled, ctx.symbols, ctx.nameArena, false, name);
    if (symIdx == SIZE_MAX) {
        symIdx = FindInNameIndex(ctx.byMangled, ctx.symbols, ctx.nameArena, true, name);
    }
    if (symIdx == SIZE_MAX || symIdx >= ctx.symbols.size()) return 0;
    const uint32_t oldRva = ctx.symbols[symIdx].old_rva;
    if (oldRva == 0) return 0;
    return CorrectRvaLocked(ctx, oldRva);
}

bool LookupFunctionByRva(uint32_t imageId, uintptr_t rva, uintptr_t& outStartRva,
    char* outName, size_t nameCap) {
    if (!outName || nameCap == 0) return false;
    outName[0] = 0;
    outStartRva = 0;
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_contexts.find(imageId);
    if (it == g_contexts.end()) return false;
    const ContextState& ctx = it->second;
    uintptr_t best = 0;
    size_t bestIdx = SIZE_MAX;
    for (size_t i = 0; i < ctx.symbols.size(); ++i) {
        const Symbol& s = ctx.symbols[i];
        if (s.kind != 0 || s.old_rva == 0) continue;
        const uintptr_t start = CorrectRvaLocked(ctx, s.old_rva);
        if (start == 0 || start > rva) continue;
        if (bestIdx == SIZE_MAX || start > best) { best = start; bestIdx = i; }
    }
    if (bestIdx == SIZE_MAX) return false;
    outStartRva = best;
    const Symbol& s = ctx.symbols[bestIdx];
    const char* name = (s.demangledOff != 0) ? ArenaCStr(ctx.nameArena, s.demangledOff)
                                             : ArenaCStr(ctx.nameArena, s.mangledOff);
    strncpy_s(outName, nameCap, name, _TRUNCATE);
    return true;
}

// 取某函数在符号库里记录的引用字符串（rva 按符号库坐标，不做映射）。
bool GetFunctionStrings(uint32_t imageId, uintptr_t rva,
    const char** out, uint32_t maxCount, uint32_t* outCount) {
    if (outCount) *outCount = 0;
    if (!out || maxCount == 0) return false;
    std::lock_guard<std::mutex> lock(g_mutex);
    auto it = g_contexts.find(imageId);
    if (it == g_contexts.end() || !it->second.loaded) return false;
    const ContextState& ctx = it->second;
    if (ctx.stringOffsets.empty()) return false;
    const uint32_t want = static_cast<uint32_t>(rva);
    for (const Symbol& sym : ctx.symbols) {
        if (sym.kind != 0 || sym.old_rva != want) continue;
        if (sym.strRefCount == 0) return false;
        uint32_t n = 0;
        for (uint32_t r = 0; r < sym.strRefCount; ++r) {
            if (n >= maxCount) break;
            const uint32_t idx = ctx.strRefData[sym.strRefOff + r];
            if (idx >= ctx.stringOffsets.size()) continue;   // 越界索引直接跳过（防御坏库）
            out[n++] = ctx.stringArena.data() + ctx.stringOffsets[idx];
        }
        if (outCount) *outCount = n;
        return n != 0;
    }
    return false;
}

bool CorrectVTableByName(uint32_t imageId, const char* name, uint32_t& outRva, uint32_t& outSlotCount) {
    if (!name || !*name) return false;
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_contexts.find(imageId);
    if (it == g_contexts.end()) return false;
    const ContextState& ctx = it->second;
    size_t symIdx = FindInNameIndex(ctx.byDemangled, ctx.symbols, ctx.nameArena, false, name);
    if (symIdx == SIZE_MAX) {
        symIdx = FindInNameIndex(ctx.byMangled, ctx.symbols, ctx.nameArena, true, name);
    }
    if (symIdx == SIZE_MAX || symIdx >= ctx.symbols.size()) return false;
    const Symbol& sym = ctx.symbols[symIdx];
    if (sym.kind != 1 || sym.slotCount == 0) return false;  // 非 vtable
    const uintptr_t corrected = CorrectRvaLocked(ctx, sym.old_rva);
    if (corrected == 0) return false;
    outRva = static_cast<uint32_t>(corrected);
    outSlotCount = static_cast<uint32_t>(sym.slotCount);
    return true;
}

MatchState GetMatchState(uint32_t imageId) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_contexts.find(imageId);
    if (it == g_contexts.end() || !it->second.loaded) return MatchState::NoContext;
    const ContextState& ctx = it->second;
    if (ctx.tableReady) return ctx.identical ? MatchState::Identical : MatchState::CrossVersion;
    // 没建表：区分"还没轮到"与"试过但失败"。
    return ctx.buildAttempted ? MatchState::BuildFailed : MatchState::NotBuilt;
}

double GetMatchRatio(uint32_t imageId) {
    std::lock_guard<std::mutex> lock(g_mutex);
    const auto it = g_contexts.find(imageId);
    if (it == g_contexts.end() || !it->second.loaded) return 0.0;
    const ContextState& ctx = it->second;
    // 只有跨版本对齐才谈"匹配率"：恒等映射是 1，未建表/失败没有可比基数。
    if (!ctx.tableReady || ctx.identical) return ctx.tableReady ? 1.0 : 0.0;
    if (ctx.map.empty()) return 0.0;
    size_t matched = 0;
    for (uint32_t v : ctx.map) {
        if (v != kUnmatched) ++matched;
    }
    return static_cast<double>(matched) / static_cast<double>(ctx.map.size());
}
}  // namespace SymbolMatch
