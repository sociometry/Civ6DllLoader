// RuntimeEntry.cpp — Civ6DllLoader v2 Loader 入口（DllLoaderRuntime 工程产物，
// 安装形态 = 游戏 exe 目录的 winmm.dll 代理；1.0.x 及更早的机器上还可能是 version.dll，
// 那种会话会在阶段 A 把自己迁移成 winmm.dll，见 LegacyProxyMigration）。
//
// v2 架构：
//   - DllMain：DisableThreadLibraryCalls → 休眠检测（自身父目录 == 游戏 exe 目录，且宿主进程是
//     CivilizationVI*.exe）通过才 spawn 工作线程；其它任何加载场合（别的进程加载了这份
//     代理 DLL、或开发中直接 LoadLibrary 本模块）→ 直接返回 TRUE，什么都不做。
//   - WorkerMain（阶段 A）：LoaderCore::InitEarly → LegacyProxyMigration（仅旧代理名会动作）
//     → HKS/Localization 导入 → UiInject::ExtractResources → LoaderHooks::InstallAll
//     → UiInject::Install → LoaderUpdate::CheckAndApplyUpdate → LoadPluginsOf(Global) → 线程退出。
//   - 阶段 B（LoadDLL detour）在游戏线程 detour 内同步执行（LoaderCore::InitializeGameCorePhase）。
//   - Global 插件仅启动时加载一次：运行期不再卸载/重装、也不再被 park；
//     主菜单开关 mod 需要重启才生效。

#include "pch.h"

#include <atomic>
#include <cwctype>
#include <string>

#include "../common/LoaderProtocol.h"
#include "LoaderCore.h"
#include "HookEngine.h"
#include "LoaderHooks.h"
#include "CrashCallStack.h"
#include "LoaderUpdate.h"
#include "LegacyProxyMigration.h"
#include "../common/Logger.h"
#include "../common/Profiler.h"
#include "Runtime.h"
#include "MinHook.h"
#include "SymbolMatch.h"
#include "ImageAddress.h"
#include "UiInject.h"
#include "ConfigIni.h"
#include "ScriptBridge.h"
#include "HavokScript.h"
#include "Localization.h"
#include "BootGuard.h"
#include "MatchSplash.h"
#include "PristineImage.h"
#include "../common/ProtonCompat.h"

namespace {

// ---- 工作线程共享状态（匿名命名空间，避免与 LoaderCore 命名空间符号冲突）----

HMODULE g_runtimeModule = nullptr;               // 本模块句柄（Civ6DllLoader.runtime.dll，持 RCDATA 102/103/104）
HMODULE g_proxyModule = nullptr;                 // 代理模块句柄（winmm.dll；用于卸载改名）
std::atomic<bool> g_stageAStarted{ false };      // 防止 Stage A 重复执行
bool g_synchronousStageA = false;                // TRUE = 经 EXE AddressOfEntryPoint 主线程同步启动

// 取模块所在目录（去掉文件名部分）。失败返回空串。
std::wstring ModuleDirectory(HMODULE hModule) {
    std::wstring buf(512, L'\0');
    for (;;) {
        DWORD len = GetModuleFileNameW(hModule, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) return {};
        if (len < buf.size()) { buf.resize(len); break; }
        buf.resize(buf.size() * 2);
    }
    std::wstring::size_type slash = buf.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    buf.resize(slash);
    return buf;
}

// 规范化：统一小写、去尾部斜杠（休眠检测用，大小写不敏感比较）。
std::wstring NormalizeDir(std::wstring path) {
    for (wchar_t& ch : path) {
        ch = static_cast<wchar_t>(towlower(ch));
    }
    while (path.size() > 1 && (path.back() == L'\\' || path.back() == L'/')) {
        path.pop_back();
    }
    return path;
}

// 进程 exe 的文件名是否形如 CivilizationVI*.exe（DX11/DX12 两个变体都命中）。
// 用"前缀 + 后缀"而不是精确两名白名单，是为了兼容将来的 CivilizationVI_*.exe 变体。
// DllMain 早调用：只碰 kernel32 与本进程堆，不读文件、不 LoadLibrary、不调其它模块导出。
// 这里确实会构造 std::wstring（exe 名超出 SSO 时走堆，不是"不分配内存"）：从进程堆分配不会
// 重入 loader lock，安全——但别在此基础上再加"加载/初始化别的模块"的活儿。
bool ProcessExeIsGame() {
    wchar_t path[MAX_PATH]{};
    const DWORD len = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return false;
    std::wstring name(path, len);
    const std::wstring::size_type slash = name.find_last_of(L"\\/");
    if (slash != std::wstring::npos) name.erase(0, slash + 1);
    for (wchar_t& ch : name) ch = static_cast<wchar_t>(towlower(ch));

    const std::wstring prefix = L"civilizationvi";
    const std::wstring ext = L".exe";
    if (name.size() < prefix.size() + ext.size()) return false;
    if (name.compare(0, prefix.size(), prefix) != 0) return false;
    return name.compare(name.size() - ext.size(), ext.size(), ext) == 0;
}

bool IsLegacyMonolithicProxyName(HMODULE hModule) {
    wchar_t buf[MAX_PATH * 4]{};
    const DWORD len = GetModuleFileNameW(hModule, buf, static_cast<DWORD>(std::size(buf)));
    if (len == 0 || len >= std::size(buf)) return false;
    std::wstring name(buf, len);
    const size_t slash = name.find_last_of(L"\\/");
    if (slash != std::wstring::npos) name.erase(0, slash + 1);
    for (wchar_t& ch : name) ch = static_cast<wchar_t>(towlower(ch));
    return name == L"winmm.dll" || name == L"version.dll";
}

// 休眠检测：**两个条件同时成立**才启动 Loader：
//   1) 自身父目录 == 进程 exe 父目录（winmm.dll / 旧 version.dll 代理安装形态）；
//   2) 拉起本模块的进程就是游戏本体（CivilizationVI*.exe）。
// 只比目录的话，任何从游戏 exe 目录加载这份代理 DLL 的进程（崩溃上报器、第三方工具、
// 覆盖层等）都会把 Loader 连同 Global 插件拉进自己的地址空间。
// whyOut 回填失败原因（静态字面量，休眠留痕用），成功时为 nullptr；不想知道就传 nullptr。
bool LoadedFromExeDirectory(HMODULE hModule, const wchar_t** whyOut) {
    if (NormalizeDir(ModuleDirectory(hModule)) != NormalizeDir(ModuleDirectory(nullptr))) {
        if (whyOut) *whyOut = L"module dir != host exe dir (not a proxy install)";
        return false;
    }
    if (!ProcessExeIsGame()) {
        if (whyOut) *whyOut = L"host exe is not CivilizationVI*.exe";
        return false;
    }
    if (whyOut) *whyOut = nullptr;
    return true;
}

// 阶段 A：跑完启动序列即返回的一次性工作线程（没有事件循环，之后一切由 detour 驱动）。
// Global 插件仅在此加载一次；之后主菜单开关 mod 只在下次启动生效。
// WorkerMain 的实际步骤。用 __try 包住会触发 C2712（函数里有带析构的局部对象），
// 所以把步骤整体挪进这个 noinline 函数，再让下面的 WorkerMain 做 SEH 包装。
__declspec(noinline) static bool WorkerMainBody() {
    // 0) 性能分析开关先注入：Profiler 在 common/，不认识 config.ini，
    //    由这里把 ENABLE_PROFILER 的值告诉它。必须在第一个 Begin 之前。
    //    注意 profTotal 是"注入之后"才取的，否则它本来就是 0、永远不产生日志。
    Profiler::SetEnabled(CfgIni::ReadProfilerEnabled());
    const int64_t profTotal = Profiler::Begin("WorkerMain(total)");

    // 0.5) 启动期崩溃检测：读上次结果、必要时弹窗处置、写本次"启动中"标记。
    //      必须在 LoadPluginsOf 之前 —— 用户点了"禁用全局插件"，插件就不能已经装完。
    //      也必须早于任何可能崩掉的步骤，否则那一步崩了这次启动不会被记到。
    BootGuard::Begin();

    // 1) 日志先行：后面的"改名 → 自更新"都要写日志，而 Logger::Init 原本埋在 InitEarly
    //    里，挪早一步。InitEarly 里还会再 Init 一次（append），只是多一行，无害。
    Logger::Init(L"Civ6DllLoader_Loader.log");
    Logger::Log("StageA: bootstrap mode=%s (singleThreadSkipFreeze=%d)",
        g_synchronousStageA ? "sync-entry-point" : "async-worker-thread",
        MH_GetSkipThreadFreeze() ? 1 : 0);
    if (const char* wineVer = ProtonCompat::WineVersion()) {
        Logger::Log("WorkerMain: running under Wine/Proton (%s)", wineVer);
    }
    CrashCallStack::InstallExceptionLogger();

    // 1.1) 旧代理名迁移（通道②）：本模块若仍以历史代理名 version.dll 装着，就在这里把自己
    //      改名成 winmm.dll。不做版本比较、不重启——本会话继续以 version.dll 跑完，
    //      下次启动加载的就是 winmm.dll。失败只留日志，最坏情形与升级前完全一致。
    //      必须在 LoaderUpdate 之前：LoaderUpdate 只认 winmm.dll。
    {
        PROFILE_SCOPE("LegacyProxyMigration");
        LegacyProxyMigration::MigrateIfLegacyProxy(g_runtimeModule);
    }

    // 1.2) 自更新检查：**必须早于符号库加载**。旧顺序在 InitEarly 之后，结果是符号库
    //      已经解压并跑完跨版本匹配（几秒到几十秒）才提示"有新 runtime"，用户白等一次。
    //      放到这里：先换 runtime，再决定要不要按当前版本做匹配。
    {
        PROFILE_SCOPE("LoaderUpdate::CheckAndApplyUpdate");
        LoaderUpdate::CheckAndApplyUpdate();
    }

    // 2) 符号匹配：加载 sidecar + 三个映像各建一张矫正表。
    //    位置很关键——在自更新之后、在**任何实际功能之前**：
    //      · 自更新先跑，免得"匹配等了半分钟才告诉你有新 runtime"；
    //      · 匹配先跑，让后续 hook / UI / 插件一上来就能用矫正表；
    //      · 期间挂起其他线程，不让游戏主线程一边加载一边被我们改表。
    //    本次若真的跑了跨版本管线（缓存未命中），说明缓存刚被重写：存完就关进程，
    //    让用户带着新缓存重启——这样"匹配"只发生一次，且永远发生在没有插件干扰的环境里。
    {
        PROFILE_SCOPE("InitSymbolMatch");
        const bool tablesOk = LoaderCore::InitSymbolMatch();
        if (!tablesOk) {
            Logger::Error("WorkerMain: 符号表未完全建好，本次会话的跨版本矫正会缺映像");
        }
        if (SymbolMatch::ConsumeComputedCrossVersion()) {
            Logger::Log("WorkerMain: 跨版本匹配完成，缓存已写入，关闭游戏进程（请重新启动）");
            Logger::Shutdown();
            ExitProcess(0);
        }
    }

    // 3) 其余基础初始化（HookAPI 表保护 / MinHook）
    {
        PROFILE_SCOPE("InitEarly");
        LoaderCore::InitEarly();
    }

    // 1.0) BootGuard::Begin 跑在 Logger::Init 之前，那时写不了日志文件，
    //      结论攒在内存里，这里补写。
    BootGuard::Report();

    // 1.2) 进程级依赖导入：HavokScript（Lua VM）与 Localization。
    // 这两个模块都是 **exe 的静态导入**（PE 导入表实证：Localization_FinalRelease.dll、
    // HavokScript_FinalRelease.dll），随进程装载、随进程退出，与对局的加载/卸载周期无关。
    // 所以在这里解析一次即可，不能放到阶段 B —— 放那里会把"进程级依赖"误表达成
    // "每局重建的能力"，且导入不全时会连累 GameCore 阶段的成败判定。
    //
    // 缺失的处置是**降级**而非拒载：各自的包装（HKS_GUARD_* 宏 / Localization 的判空）
    // 已经逐入口返回安全默认值 + 限次日志。插件可能压根不用 Lua 或本地化，
    // 没有理由因为一个可选依赖残缺就拒绝加载它。
    {
        PROFILE_SCOPE("InitHavokScript");
        if (!hks::InitHavokScript()) {
            Logger::Warn("WorkerMain: HavokScript imports incomplete; Lua APIs degraded");
        }
    }
    {
        PROFILE_SCOPE("Localization::InitScript");
        Localization::InitScript();
    }

    // 1.5) 释放内嵌 FrontEnd UI 资源到 exe 目录的 Civ6DllLoader 子目录
    {
        PROFILE_SCOPE("UiInject::ExtractResources");
        UiInject::ExtractResources();
    }

    // 1.6) 开关文件：与 UI 资源同目录。文件缺失时以两个 true 新建。
    //      必须在第 4 步读 ENABLE_GLOBAL 之前完成。
    {
        PROFILE_SCOPE("CfgIni::EnsureExists");
        CfgIni::EnsureExists();
    }

    // Batch all Stage A HookSite installations (CrashCallStack, ScriptBridge, Global plugins)
    // into a single MH_ApplyQueued() transaction instead of N per-hook SuspendThread freezes.
    {
        HookEngine::HookBatchScope stageABatch;

        // 2) hook 安装（LoadDLL / UnloadDLL；失败静默降级）
        {
            PROFILE_SCOPE("LoaderHooks::InstallAll");
            if (!LoaderHooks::InstallAll()) {
                Logger::Warn("hook 安装降级");
            }
        }

        // 2.2) 崩溃对话框 Call Stack 增强（失败静默降级）
        {
            PROFILE_SCOPE("CrashCallStack::Init");
            if (!CrashCallStack::Init()) {
                Logger::Warn("CrashCallStack 降级");
            }
        }

        // 2.5) FrontEnd UI 注入 hook（失败静默降级）
        {
            PROFILE_SCOPE("UiInject::Install");
            if (!UiInject::Install()) {
                Logger::Warn("FrontEnd UI 注入 hook 降级");
            }
        }

        // 3.5) Loader 自身的 Lua 接口（DllLoader 表）。必须在 LoadPluginsOf 之前：
        //      它对所有 thread 生效，且不依赖是否有插件。
        {
            PROFILE_SCOPE("ScriptBridge::EnsureLoaderLuaGlobalsInstalled");
            ScriptBridge::EnsureLoaderLuaGlobalsInstalled();
        }

        // Pre-warm GetMainLuaState AOB anchor while PristineImage is already loaded and .text
        // has zero hooks, preventing a 21 MB PristineImage reload at the Main Menu.
        {
            PROFILE_SCOPE("ScriptBridge::PrewarmMainLuaState");
            (void)ScriptBridge::GetMainLuaStateImpl();
        }

        // 4) 阶段 A：加载启用 Mod 的 Global 插件（仅此一次；运行期不重查，开关 mod 重启生效）
        //    ENABLE_GLOBAL=false 只跳过插件加载，Loader 自身的钩子/UI 注入/自更新照常。
        if (CfgIni::ReadGlobalEnabled()) {
            PROFILE_SCOPE("LoadPluginsOf(Global)");
            LoaderCore::LoadPluginsOf(LoaderCore::PluginCategory::Global);
        } else {
            Logger::Log("WorkerMain: ENABLE_GLOBAL=false; Global plugins not loaded");
        }
    }

    // Release cached on-disk executable image & .text section bytes (~36.8 MB) once Stage A hooks
    // and Global plugins are loaded; GetSectionByRva() reloads lazily if ever needed again.
    PristineImage::Reset(ImageAddress::IdentifyExecutable());

    // 阶段 A 收尾：先结束总计时，再打汇总 —— 否则 total 里不含汇总本身的耗时。
    Profiler::End("WorkerMain(total)", profTotal);
    Profiler::LogSummary("stage A");

    return true;
}

// ---- 顶层 SEH 兜底 ----
//
// 为什么必须有：这是一条独立工作线程的入口，逃出去的异常没人接 ——
//   * 访问违例等硬件异常（KiUserExceptionDispatcher 找不到处理器）-> 直接带崩进程；
//   * /EHsc 下未捕获的 C++ 异常 -> std::terminate -> 同样带崩。
// 而这里的代码跑在【游戏已经起来、但主菜单还没显示】的窗口里，崩了用户连关插件的
// UI 都进不去。所以整体套一层，把"静默消失"变成"留一条 [ERROR] 后降级继续"。
//
// 已知的崩溃点（各步骤自己的 try/catch 只覆盖了其中一部分）：
//   UiInject::ExtractResources / LoaderUpdate::CheckAndApplyUpdate / LegacyProxyMigration
//   / CfgIni / LoaderHooks::InstallAll / ScriptBridge 装 Lua 全局 —— 都没有内部兜底。
// 本进程映像文件的完整路径（供 SymbolMatch 从磁盘建表）。
static std::wstring SelfImagePath() {
    wchar_t buf[MAX_PATH * 4] = {};
    const DWORD n = GetModuleFileNameW(nullptr, buf, static_cast<DWORD>(std::size(buf)));
    return std::wstring(buf, n);
}

// 从 <game>\Base\Binaries\Win64Steam\CivilizationVI*.exe 回到 <game>\，用来拼另外两个映像的路径。
static std::wstring GameRootFromExe(const std::wstring& exePath) {
    std::wstring dir = exePath;
    for (int i = 0; i < 4; ++i) {   // 退 4 级：Win64Steam -> Binaries -> Base -> <game>
        const size_t pos = dir.find_last_of(L"\\/");
        if (pos == std::wstring::npos) return std::wstring();
        dir.resize(pos);
    }
    if (!dir.empty() && dir.back() != L'\\' && dir.back() != L'/') dir += L'\\';
    return dir;
}

__declspec(noinline) static bool RunStageASeh() {
    __try {
        return WorkerMainBody();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        // 此时 Logger 可能还没 Init（InitEarly 就崩了），Logger::Error 会因无文件句柄
        // 而只走 OutputDebugString —— 这正是想要的行为，绝不在这里再碰磁盘。
        Logger::Error("WorkerMain: 启动序列崩溃 code=0x%08X，已拦截，"
                      "本次会话降级继续（Loader 部分功能不可用）",
            GetExceptionCode());
        return false;
    }
}

DWORD WINAPI WorkerMain(LPVOID) {
    RunStageASeh();
    return 0;
}

}  // namespace

// ---- LoaderCore 阶段 A 基础初始化（本文件实现）----
HMODULE LoaderCore::RuntimeModuleHandle() {
    return g_runtimeModule;
}

HMODULE LoaderCore::ProxyModuleHandle() {
    return g_proxyModule ? g_proxyModule : g_runtimeModule;
}

// Thin winmm.dll proxy entry point: runs Stage A synchronously on the main thread
// at EXE AddressOfEntryPoint (outside Loader Lock, before WinMain/DXVK/VKD3D/TBB).
// When singleThreaded != FALSE, MinHook skips SuspendThread freezes during Stage A.
extern "C" __declspec(dllexport) BOOL WINAPI Civ6Loader_InitStageA(HMODULE proxyModule, BOOL singleThreaded) {
    if (g_stageAStarted.exchange(true, std::memory_order_acq_rel)) {
        return TRUE;
    }
    if (proxyModule) {
        g_proxyModule = proxyModule;
    }
    g_synchronousStageA = (singleThreaded != FALSE);
    struct SkipFreezeGuard {
        bool active;
        explicit SkipFreezeGuard(bool enable) : active(enable) {
            if (active) MH_SetSkipThreadFreeze(TRUE);
        }
        ~SkipFreezeGuard() {
            if (active) MH_SetSkipThreadFreeze(FALSE);
        }
    } skipFreezeGuard(singleThreaded != FALSE);
    return RunStageASeh() ? TRUE : FALSE;
}

// 符号匹配：加载 sidecar + 为三个映像（当前 exe / 另一个 exe 变体 / GameCore XP2）
// 各建一张矫正表。必须在自更新之后、任何实际功能（hook、UI、插件）之前跑完。
// 匹配期间挂起其他线程，结束后由调用方决定是否"存好缓存就退出"。
bool LoaderCore::InitSymbolMatch() {
    const HookImageId exeImage = ImageAddress::IdentifyExecutable();
    const std::wstring exePath = SelfImagePath();
    const std::wstring gameRoot = GameRootFromExe(exePath);
    const std::wstring gcPath = gameRoot + L"\\DLC\\Expansion2\\Binaries\\Win64\\GameCore_XP2_FinalRelease.dll";

    if (!SymbolMatch::Init(g_runtimeModule, static_cast<uint32_t>(exeImage),
            exePath.c_str(), gcPath.c_str())) {
        Logger::Error("InitSymbolMatch: SymbolMatch::Init 失败（sidecar 缺失，继续）");
        return false;
    }

    // 当前 exe（DX11/DX12）若有对应模块，先建档，供插件按旧 exe RVA 矫正。
    // 缺模块 / 建档失败一律 fail-closed：该映像的 ResolveByRva/ResolveByName 返回 nullptr，
    // 不回退原 RVA（原 RVA 在更新后本就是错的）——所以这几种情况必须留下醒目日志。
    Logger::Log("InitSymbolMatch: exe variant=%s (image=%u)",
        exeImage == kHookImageExeDx11 ? "DX11" :
            (exeImage == kHookImageExeDx12 ? "DX12" : "unknown"),
        static_cast<unsigned>(exeImage));
    if (exeImage == kHookImageInvalid) {
        Logger::Log("InitSymbolMatch: [WARN] executable image not identified (DX11/DX12) - "
                    "exe-domain RVA correction disabled");
        return false;
    }
    if (!SymbolMatch::HasContext(exeImage)) {
        Logger::Log("InitSymbolMatch: [WARN] sidecar has no module for exe image=%u - old exe RVAs "
                    "cannot be corrected (ResolveByRva/ResolveByName return nullptr)",
            static_cast<unsigned>(exeImage));
        return false;
    }

    // 只为当前进程实际会用到的两张映像建表：当前 exe 变体 + GameCore(XP2)。
    // 跳过另一套未运行的 DX 变体（例如 DX11 进程不再读取/映射 266 MB 的 CivilizationVI_DX12.exe）。
    struct Job { const wchar_t* path; HookImageId id; const char* label; };
    const Job jobs[] = {
        { exePath.c_str(), exeImage, "exe(current)" },
        { gcPath.c_str(),  kHookImageGameCoreXP2, "GameCore(XP2)" },
    };

    // 挂起/恢复由 SymbolMatch 内部按需处理：它先算 pdata 指纹、比对缓存头，**确认这个
    // 映像真的要跑跨版本管线**之后才挂起其他线程，跑完立刻恢复。所以热启动（两份缓存
    // 全命中）完全不挂起，冷启动也只在该映像真正匹配的那段时间挂起。
    bool allOk = true;
    for (const Job& j : jobs) {
        if (!SymbolMatch::HasContext(j.id)) {
            Logger::Log("InitSymbolMatch: sidecar has no module for %s (image=%u) - skip",
                j.label, static_cast<unsigned>(j.id));
            continue;
        }
        const bool ok = SymbolMatch::BuildNewTableFromFile(j.id, j.path);
        if (ok) {
            // 成功不打日志：BuildNewTableImpl 已经打过
            // "SymbolMatch: table ready old=.. new=.. matched=.. took=.." 和
            // "flat map ready ..."，这里再报一遍只会让人以为同一个映像建了两次表。
        } else {
            allOk = false;
            Logger::Error("InitSymbolMatch: [WARN] table build FAILED %s (image=%u) - that "
                          "image cannot be corrected this session (no raw-RVA fallback)",
                j.label, static_cast<unsigned>(j.id));
        }
    }
    SymbolMatch::CompactAfterInit(static_cast<uint32_t>(exeImage));
    return allOk;
}

// 阶段 A 的其余基础初始化。符号表已由 InitSymbolMatch 建好，这里只做剩下的两件事。
void LoaderCore::InitEarly() {
    Logger::Init(L"Civ6DllLoader_Loader.log");
    Logger::Log("InitEarly: runtimeVersion=0x%08X", kLoaderRuntimeVersion);
    // HookAPI 表必须落在只读页：插件写它要当场 AV，而不是静默改掉 Loader 的行为。
    LoaderCore::VerifyHookApiTableProtection();
    if (!Runtime::InitMinHook()) {
        Logger::Error("InitEarly: Runtime::InitMinHook 失败（hook 功能不可用，继续）");
    }
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        g_runtimeModule = hModule;
        // Split-proxy architecture (default on Linux/Proton): when loaded as
        // Civ6DllLoader.runtime.dll by the thin winmm.dll proxy, do NOT spawn an async
        // WorkerMain thread here; wait for synchronous Civ6Loader_InitStageA() at EXE entry.
        if (!IsLegacyMonolithicProxyName(hModule)) {
            return TRUE;
        }
        // Legacy monolithic fallback (Windows single-DLL winmm.dll / version.dll):
        const wchar_t* sleepWhy = nullptr;
        if (!LoadedFromExeDirectory(hModule, &sleepWhy)) {
            std::wstring msg = L"[Civ6DllLoader] sleeping: ";
            msg += sleepWhy;
            msg += L" | module=";
            msg += ModuleDirectory(hModule);
            OutputDebugStringW(msg.c_str());
            return TRUE;
        }
        g_proxyModule = hModule;
        if (!g_stageAStarted.exchange(true, std::memory_order_acq_rel)) {
            g_synchronousStageA = false;
            HANDLE hThread = CreateThread(nullptr, 0, WorkerMain, nullptr, 0, nullptr);
            if (hThread) CloseHandle(hThread);  // 不等待
        }
    } else if (reason == DLL_PROCESS_DETACH) {
        g_runtimeModule = nullptr;
        g_proxyModule = nullptr;
    }
    return TRUE;
}

