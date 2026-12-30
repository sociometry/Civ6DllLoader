// CrashCallStack.cpp — 崩溃对话框 Call Stack 增强（docs/crash-callstack-analysis.md）。
//
// 挂钩站点（双变体，AOB 均在 DX11/DX12 当前构建 IDA 里验证唯一命中函数起点）：
//   * WalkStack：dx11 RVA 0x987640（rva_to_symbol 核对）走 ResolveExeTarget（pdata 矫正 + AOB 兜底）；
//     dx12 符号库无该家族名字，直接 AOB（ResolveByPatternCore）。
//   * 帧回调：两变体均无官方符号名，直接 AOB。
//   * Dest 文本缓冲：数据全局，按 ResolveDataByAob 约定从 RIP 相对 lea 解出，不写数据 RVA。
//
// 显示格式："模块 ! 符号+0x<函数内偏移>  [RVA 0x…]"（sidecar 已知映像，具名函数带偏移）
// 或 "模块 ! 0x绝对…  [RVA 0x…]"（其它模块，地址列与已知映像统一为 RVA）。
// 符号来自 SymbolMatch::LookupFunctionByRva（sidecar 符号表反查，含跨版本矫正）。

#include "pch.h"

#include "CrashCallStack.h"
#include "LoaderCore.h"
#include "ImageAddress.h"
#include "AddressResolve.h"
#include "HookEngine.h"
#include "SymbolMatch.h"
#include "../common/Logger.h"
#include "../common/ProtonCompat.h"

#include <dbghelp.h>
#include <psapi.h>
#include <cstdio>
#include <cstring>
#include <cstdarg>
#include <cwchar>

#pragma comment(lib, "dbghelp.lib")

namespace {

// ---- AOB（tools/aobgen.py 生成；DX11/DX12 双变体均唯一命中、delta=0、index=1）----
// 生成命令（游戏更新后重跑并核对）：
//   python tools/aobgen.py site --exe <CivilizationVI.exe>     --rva WalkStack=0x987640 FrameCallback=0x9861D0
//   python tools/aobgen.py site --exe <CivilizationVI_DX12.exe> --rva WalkStack=0x995FD0 FrameCallback=0x994B60
//   python tools/aobgen.py data --exe <exe> --slot Dest=0x2D0AB20   (DX12: 0xF45A460)
constexpr char kAob_WalkStack[] =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 56 48 81 EC 30 06 00 00";
constexpr char kAob_FrameCallback[] =
    "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 56 B8 50 10 00 00";
// Dest：mov [rsp+rcx+disp8],0 | lea rcx,[rip+disp32]；xx 组目标段 = lea，运行期解 disp32。
constexpr char kAob_Dest[] =
    "C6 44 0C 41 00 | 48 8D 0D xx xx xx xx";

constexpr HookInfoExe kExeWalkStack = {
    HookRva(0x987640),          // dx11：RVA 经 rva_to_symbol -dx11 核对
    HookRva(0),                 // dx12：不走此表（见 Init，直接 AOB）
};

using WalkStackFn = int(__fastcall*)(void* self, const void* ctx,
    bool(__fastcall* cb)(uint64_t, void*), void* user);
using FrameCbFn = bool(__fastcall*)(uint64_t addr, void* user);

WalkStackFn g_origWalkStack = nullptr;
FrameCbFn g_origFrameCallback = nullptr;
char* g_dest = nullptr;
CRITICAL_SECTION g_cs;
bool g_dbghelpReady = false;
PVOID g_vectoredHandler = nullptr;
LPTOP_LEVEL_EXCEPTION_FILTER g_prevUnhandledFilter = nullptr;
bool g_unhandledFilterInstalled = false;
volatile LONG g_inExceptionLogger = 0;
HANDLE g_crashLog = INVALID_HANDLE_VALUE;

// 崩溃路径专用日志：不碰 Logger 的 mutex/CRT stream。
void CrashLog(const char* format, ...) {
    char buf[2048];
    va_list args;
    va_start(args, format);
    vsnprintf_s(buf, sizeof(buf), _TRUNCATE, format, args);
    va_end(args);
    if (g_crashLog == INVALID_HANDLE_VALUE) {
        wchar_t local[MAX_PATH]{};
        const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
        std::wstring path;
        if (n > 0 && n < MAX_PATH) {
            path = std::wstring(local) +
                L"\\Firaxis Games\\Sid Meier's Civilization VI\\Logs\\Civ6DllLoader_Loader.log";
        }
        if (!path.empty()) {
            g_crashLog = CreateFileW(path.c_str(), FILE_APPEND_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL, nullptr);
        }
        // 主日志被占用时退回独立临时日志，崩溃信息不能丢。
        if (g_crashLog == INVALID_HANDLE_VALUE) {
            wchar_t dir[MAX_PATH]{};
            if (GetTempPathW(MAX_PATH, dir)) {
                path = std::wstring(dir) + L"Civ6DllLoader_Crash.log";
                g_crashLog = CreateFileW(path.c_str(), FILE_APPEND_DATA,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, nullptr);
            }
        }
    }
    if (g_crashLog == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(g_crashLog, buf, static_cast<DWORD>(strlen(buf)), &written, nullptr);
    WriteFile(g_crashLog, "\r\n", 2, &written, nullptr);
    FlushFileBuffers(g_crashLog);
}

void LogCrashAddress(const char* what, const void* addr) {
    HMODULE m = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCWSTR>(addr), &m);
    char mod[96] = "???";
    uintptr_t rva = 0;
    if (m) {
        wchar_t p[MAX_PATH];
        if (GetModuleFileNameW(m, p, MAX_PATH)) {
            const wchar_t* b = wcsrchr(p, L'\\');
            b = b ? b + 1 : p;
            WideCharToMultiByte(CP_UTF8, 0, b, -1, mod, sizeof(mod), nullptr, nullptr);
        }
        rva = reinterpret_cast<uintptr_t>(addr) - reinterpret_cast<uintptr_t>(m);
    }
    CrashLog("CrashCallStack: %s addr=%p module=%s rva=0x%llX",
        what, addr, mod, static_cast<unsigned long long>(rva));
}

void LogExceptionRecord(const char* source, EXCEPTION_POINTERS* info) {
    if (!info || !info->ExceptionRecord) return;
    const DWORD code = info->ExceptionRecord->ExceptionCode;
    if ((code & 0xF0000000u) != 0xC0000000u) return;
    if (InterlockedCompareExchange(&g_inExceptionLogger, 1, 0) != 0) return;
    LogCrashAddress(source, info->ExceptionRecord->ExceptionAddress);
    CrashLog("CrashCallStack: %s code=0x%08X tid=%lu flags=0x%X",
        source, code, GetCurrentThreadId(), info->ExceptionRecord->ExceptionFlags);
    if (code == EXCEPTION_ACCESS_VIOLATION && info->ExceptionRecord->NumberParameters >= 2) {
        CrashLog("CrashCallStack: access violation type=%llu target=0x%llX",
            static_cast<unsigned long long>(info->ExceptionRecord->ExceptionInformation[0]),
            static_cast<unsigned long long>(info->ExceptionRecord->ExceptionInformation[1]));
    }
    InterlockedExchange(&g_inExceptionLogger, 0);
}

LONG CALLBACK VectoredExceptionLogger(EXCEPTION_POINTERS* info) {
    LogExceptionRecord("veh", info);
    return EXCEPTION_CONTINUE_SEARCH;
}

LONG WINAPI UnhandledExceptionLogger(EXCEPTION_POINTERS* info) {
    LogExceptionRecord("unhandled", info);
    if (g_prevUnhandledFilter && g_prevUnhandledFilter != UnhandledExceptionLogger) {
        return g_prevUnhandledFilter(info);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

// 幂等初始化 dbghelp：游戏崩溃路径自己从不调 SymInitialize（LoadSymbols 死代码）。
// 容忍"已被别人初始化"（Civ6ToolHost 等）：SymInitialize 失败后其余调用仍有效。
void EnsureDbghelp() {
    EnterCriticalSection(&g_cs);
    if (g_dbghelpReady) { LeaveCriticalSection(&g_cs); return; }
    HANDLE h = GetCurrentProcess();
    SymInitialize(h, nullptr, TRUE);  // 失败 = 已初始化，继续
    SymSetOptions(SymGetOptions() | SYMOPT_LOAD_LINES);
    wchar_t cur[1024] = L"";
    SymGetSearchPathW(h, cur, 1024);
    wchar_t exePath[MAX_PATH] = L"";
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    if (wchar_t* slash = wcsrchr(exePath, L'\\')) *slash = 0;
    wchar_t path[2048];
    swprintf(path, 2048, L"%s%s%s", cur, cur[0] ? L";" : L"", exePath);
    SymSetSearchPathW(h, path);
    // 补全模块（含晚加载者）：StackWalk64 的 SymFunctionTableAccess64 需要模块在表里才有 unwind。
    HMODULE mods[512];
    DWORD needed = 0;
    if (K32EnumProcessModules(h, mods, sizeof(mods), &needed)) {
        const size_t avail = needed / sizeof(HMODULE);
        const DWORD count = static_cast<DWORD>(avail < 512u ? avail : 512u);
        for (DWORD i = 0; i < count; ++i) {
            MODULEINFO mi{};
            wchar_t name[MAX_PATH];
            if (!K32GetModuleInformation(h, mods[i], &mi, sizeof(mi))) continue;
            if (!GetModuleFileNameW(mods[i], name, MAX_PATH)) continue;
            SymLoadModuleExW(h, nullptr, name, nullptr,
                reinterpret_cast<DWORD64>(mi.lpBaseOfDll), mi.SizeOfImage, nullptr, 0);
        }
    }
    g_dbghelpReady = true;
    LeaveCriticalSection(&g_cs);
}

// 帧格式化：替换游戏回调的 "??? ! ??? ???, line 0"。崩溃路径要求异常安全、无大分配。
bool __fastcall Hook_FrameCallback(uint64_t addr, void* /*user*/) {
    if (!g_dest) return true;
    HMODULE m = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCWSTR>(addr), &m);
    char mod[96] = "???";
    if (m) {
        wchar_t p[MAX_PATH];
        if (GetModuleFileNameW(m, p, MAX_PATH)) {
            const wchar_t* b = wcsrchr(p, L'\\');
            b = b ? b + 1 : p;
            WideCharToMultiByte(CP_UTF8, 0, b, -1, mod, sizeof(mod), nullptr, nullptr);
        }
    }
    const uintptr_t rva = static_cast<uintptr_t>(addr) - reinterpret_cast<uintptr_t>(m);
    HookImageId img = kHookImageInvalid;
    if (m && m == GetModuleHandleW(nullptr)) {
        img = LoaderCore::CurrentExeImage();
    } else if (m) {
        const HookImageId gc = ImageAddress::LoadedGameCore();
        HookImageInfo ii{};
        if (gc != kHookImageInvalid && ImageAddress::GetInfo(gc, &ii) &&
            reinterpret_cast<HMODULE>(ii.base) == m) {
            img = gc;
        }
    }
    char sym[256];
    char addrText[64];
    if (img != kHookImageInvalid) {
        uintptr_t start = 0;
        if (SymbolMatch::LookupFunctionByRva(static_cast<uint32_t>(img), rva, start, sym, sizeof(sym)) && sym[0]) {
            // 具名函数追加函数内偏移 +0x…（sub_ 占位名原样保留）
            if (strncmp(sym, "sub_", 4) != 0 && rva >= start) {
                const size_t len = strnlen(sym, sizeof(sym));
                if (len < sizeof(sym) - 1)
                    snprintf(sym + len, sizeof(sym) - len, "+0x%llX",
                        static_cast<unsigned long long>(rva - start));
            }
        } else {
            snprintf(sym, sizeof(sym), "sub_%llX", static_cast<unsigned long long>(rva));
        }
        snprintf(addrText, sizeof(addrText), "RVA 0x%llX", static_cast<unsigned long long>(rva));
    } else {
        // 与已知映像格式统一：地址列一律 [RVA …]，符号列放绝对地址
        snprintf(sym, sizeof(sym), "0x%llX", static_cast<unsigned long long>(addr));
        snprintf(addrText, sizeof(addrText), "RVA 0x%llX", static_cast<unsigned long long>(rva));
    }
    char line[0x400];
    snprintf(line, sizeof(line), "%s ! %s  [%s]\r\n", mod, sym, addrText);
    CrashLog("CrashCallStack: frame %s", line);
    strncat_s(g_dest, 0x10000, line, 0x400);
    return true;
}

int __fastcall Hook_WalkStack(void* self, const void* ctx, FrameCbFn cb, void* user) {
    CrashLog("CrashCallStack: WalkStack begin tid=%lu ctx=%p", GetCurrentThreadId(), ctx);
    EnsureDbghelp();
    return g_origWalkStack(self, ctx, cb, user);
}

}  // namespace

void CrashCallStack::InstallExceptionLogger() {
    if (!g_unhandledFilterInstalled) {
        g_prevUnhandledFilter = SetUnhandledExceptionFilter(UnhandledExceptionLogger);
        g_unhandledFilterInstalled = true;
        Logger::Log("CrashCallStack: unhandled exception logger installed");
    }
    // Never install a priority-1 first-chance VEH by default: it fires before Wine/DXVK/VKD3D/game
    // SEH handlers and calls GetModuleHandleExW (Loader Lock) + blocking file I/O on handled faults.
    // Opt-in via CIV6_ENABLE_VEH=1 for targeted diagnostics only.
    if (ProtonCompat::EnvFlagEnabled(L"CIV6_ENABLE_VEH")) {
        if (!g_vectoredHandler) {
            g_vectoredHandler = AddVectoredExceptionHandler(1, VectoredExceptionLogger);
            Logger::Log("CrashCallStack: opt-in VEH installed %s",
                g_vectoredHandler ? "ok" : "failed");
        }
    }
}

bool CrashCallStack::Init() {
    const HookImageId img = LoaderCore::CurrentExeImage();
    if (img == kHookImageInvalid) {
        Logger::Warn("CrashCallStack: exe 未识别，降级");
        return false;
    }
    InitializeCriticalSection(&g_cs);
    InstallExceptionLogger();
    g_dest = static_cast<char*>(LoaderCore::ResolveDataByAobCore(img, kAob_Dest));
    if (g_dest && !ImageAddress::Contains(img, g_dest)) g_dest = nullptr;
    void* walk = (img == kHookImageExeDx11)
        ? LoaderCore::ResolveExeTarget(kExeWalkStack, 1)
        : AddressResolve::ResolveByPatternCore(img, kAob_WalkStack, kSectionText, 1);
    void* cb = AddressResolve::ResolveByPatternCore(img, kAob_FrameCallback, kSectionText, 1);
    if (!g_dest || !walk || !cb) {
        Logger::Warn("CrashCallStack: 取址失败 dest=%p walk=%p cb=%p，降级", g_dest, walk, cb);
        return false;
    }
    const bool okW = HookEngine::InstallLoaderDetourOnSite(
        walk, reinterpret_cast<void*>(&Hook_WalkStack),
        reinterpret_cast<void**>(&g_origWalkStack), "CrashCallStack.WalkStack");
    const bool okC = HookEngine::InstallLoaderDetourOnSite(
        cb, reinterpret_cast<void*>(&Hook_FrameCallback),
        reinterpret_cast<void**>(&g_origFrameCallback), "CrashCallStack.FrameCallback");
    Logger::Log("CrashCallStack: image=%u walk=%d cb=%d dest=%p",
        static_cast<unsigned>(img), okW ? 1 : 0, okC ? 1 : 0, g_dest);
    return okW && okC;
}
