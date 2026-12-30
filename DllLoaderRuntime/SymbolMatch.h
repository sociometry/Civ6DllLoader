#pragma once
#include <cstdint>
#include <windows.h>

#include "../common/HookAPI.h"   // HookImageId

namespace SymbolMatch {
    // 加载 sidecar：多模块容器 v1（Header + ModuleDesc[]，每个模块独立 pdata/符号/槽位/堆/AOB；
    // 单模块符号库也是它，moduleCount=1）。先读旁路文件 Civ6DllLoader.symdb.bin，再 RCDATA 资源 102。
    // 压缩信封 "C6XC"(algo 1=LZMA1) 可解；裸 "C6SD" 直接透传。
    // 返回 false = sidecar 缺失/损坏。注意调用方的处置不同：RuntimeEntry::InitEarly 只记日志继续
    // （缺 sidecar 时该映像不做 RVA 矫正，fail-closed 返回 0，不回退原 RVA）；
    // AttachGameCore 只在"有上下文但建表失败"时拒绝注入。
    bool Init(HMODULE runtimeModule, uint32_t activeExeImageId = 0,
        const wchar_t* activeExePath = nullptr, const wchar_t* gameCorePath = nullptr);

    // 是否存在该映像的 sidecar 上下文（决定是否需要为它建档；没有就跳过）。
    bool HasContext(uint32_t imageId);

    // 解析目标映像的 .pdata + 算签名 + 身份判定 + 缓存 + 跨版本匹配，产出该模块 old->new 映射。
    // imageId 取 HookImageId（1=ExeDx11, 2=ExeDx12, 5=GameCoreXP2）。
    bool BuildNewTable(uint32_t imageId, HMODULE target);

    // 从磁盘映像建表（不依赖模块已加载、不受 MinHook/第三方补丁影响）。
    // 启动时用它对 exe / 另一个 exe 变体 / GameCore 各建一张表并写缓存。
    // path 是 PE 文件路径；映像视图会常驻到进程结束（ctx.newBase 指向它）。
    bool BuildNewTableFromFile(uint32_t imageId, const wchar_t* path);

    // 建表完成后释放仅用于匹配阶段的临时数据（磁盘映像视图、AOB/vice/headHash 表，以及
    // 与当前进程无关的另一套 DX 变体上下文），在保持 CorrectRva/CorrectByName/Lookup/Strings
    // 语义完全不变的前提下大幅降低常驻内存。
    void CompactAfterInit(uint32_t activeExeImageId);

    // 建表时用的那份磁盘映像的 (SizeOfImage, TimeDateStamp) 是否与给的一致。
    // 用于进对局时确认"加载的 GameCore 就是启动时建表用的那个文件"。
    bool MatchesDiskBuild(uint32_t imageId, uint32_t sizeOfImage, uint32_t timeDateStamp);

    // 作废某个映像的矫正表：清掉 flatMap / map，并把 tableReady 置 false。
    // 用途：引擎实际加载的模块与启动时建表用的那份磁盘文件不是同一个构建
    // （MatchesDiskBuild 返回 false）时，继续用旧表会把 RVA 解析到错误函数。
    // 作废后 CorrectRva 返回 0，插件走"取址失败→降级"的 fail-closed 路径。
    void InvalidateContext(uint32_t imageId);

    // 取走并清零"本次是否真的跑过跨版本匹配"的标志。
    // true = 至少有一个映像走了完整管线（而不是命中缓存），此时缓存已被重写，
    // 调用方应当关掉进程让用户带缓存重启。
    bool ConsumeComputedCrossVersion();

    // 矫正 old_rva -> new_rva；无法矫正返回 0。
    uintptr_t CorrectRva(uint32_t imageId, uintptr_t oldRva);

    // 按名矫正（name 是 demangled 或 mangled 名）；无法矫正返回 0。
    uintptr_t CorrectByName(uint32_t imageId, const char* name);

    // 崩溃栈显示反查： corrected 起点 ≤ rva 的最近 Function 符号（含跨版本矫正）。
    // 命中返回 true，outStartRva=函数起点，outName 拷入 demangled（无则 mangled，可能为空串）。
    // 仅崩溃路径调用：identical 构建逐条恒等比较，跨版本逐条查 map，性能可接受。
    bool LookupFunctionByRva(uint32_t imageId, uintptr_t rva, uintptr_t& outStartRva,
        char* outName, size_t nameCap);

    // 取某个函数在符号库里记录的「引用的字符串」（按引用顺序）。
    // rva 按【符号库坐标】解释（调用方默认它与符号库对齐，不做任何 old->new 映射）。
    // 命中的字符串指针指向 Loader 内部存储，内容在容器未重载前稳定；outCount 写实际条数。
    // 返回 false = 该映像无上下文 / 该 rva 无符号记录 / 该函数没有字符串记录。
    bool GetFunctionStrings(uint32_t imageId, uintptr_t rva,
        const char** out, uint32_t maxCount, uint32_t* outCount);

    // 按 vtable 符号名（demangled/mangled）查矫正后的 vtable RVA 与槽位数。
    bool CorrectVTableByName(uint32_t imageId, const char* name, uint32_t& outRva, uint32_t& outSlotCount);

    // 内置符号库与该映像的匹配状态（供插件判断"我的硬编码 RVA/符号名还能不能用"）。
    enum class MatchState {
        NoContext,     // sidecar 里没有该映像的模块：完全没有符号库，无法矫正
        NotBuilt,      // 有上下文但尚未建表（映像还没加载 / 建表未执行）
        BuildFailed,   // 建表失败：本次会话该映像不做矫正
        Identical,     // 符号库与该映像同一构建：RVA 恒等，最可靠
        CrossVersion   // 跨版本对齐成功：RVA 已矫正，但存在个别未匹配项
    };

    // 查询状态。不持锁地读快照，仅用于诊断/日志/降级决策，不要拿它当"能解析"的保证——
    // 真正的判据始终是 CorrectRva/CorrectByName 的返回值。
    MatchState GetMatchState(uint32_t imageId);

    // 该映像跨版本对齐的匹配率（已匹配 pdata 条目 / 总条目）。仅 CrossVersion 状态有意义；
    // 其它状态返回 1.0（恒等或不可用，没有"部分匹配"的概念）。
    double GetMatchRatio(uint32_t imageId);

    // "去 DRM 视图"的 SizeOfImage：剥掉 PE 节表末尾连续的 .bind 段（SecVR 遗留 DRM 段）
    // 后按 SectionAlignment 重算；无 DRM 段或算出的值不合理时原样返回 nt 的 SizeOfImage。
    //
    // 【只能用于构建身份判定】—— 同一份代码去不去 DRM，末节 .bind 的有无会让原始
    // SizeOfImage 差 0x33000（DX11 0x3704000↔0x36D1000、DX12 0xFE55000↔0xFE22000），
    // 而 TimeDateStamp 与 .pdata 表逐字节不变。sidecar 的 baseSizeOfImage 记的也是去 DRM
    // 视图，所以任何"这个映像是不是我认识的那个构建"的比较，两边都必须用本函数。
    //
    // 【不能用于边界检查】—— 越界/区间检查必须用 nt->OptionalHeader.SizeOfImage 原始值，
    // 那是镜像实际占据的大小；拿 sidecar 里的历史值去约束当前映像是错的。
    uint32_t NormalizedSizeOfImage(const IMAGE_NT_HEADERS* nt);
}
