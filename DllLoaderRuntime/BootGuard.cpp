#include "pch.h"
#include "BootGuard.h"

#include "../common/LoaderProtocol.h"
#include "../common/Logger.h"
#include "../common/ProtonCompat.h"
#include "ConfigIni.h"
#include "LoaderCore.h"
#include "LoaderUsage.h"

#include <shlobj.h>
#include <cstdio>
#include <cwchar>
#include <string>

#pragma comment(lib, "Shell32.lib")

namespace {

// 阈值：连续 2 次 -> 提议禁用全局插件；连续 3 次 -> 提议卸载 loader。
constexpr int kStreakDisableGlobal = 2;
constexpr int kStreakUninstall = 3;

// 状态文件里两种阶段。ready = 上次成功进到主菜单；boot = 上次没走到那里就没了。
constexpr wchar_t kPhaseBoot[] = L"boot";
constexpr wchar_t kPhaseReady[] = L"ready";

struct State {
    std::wstring phase;
    int streak = 0;
    bool existed = false;
};

// 待落日志的摘要：Begin() 跑在 Logger::Init 之前，那时写不了文件，
// 所以先攒在这里，等 InitEarly 完成后由 Report() 一次写出。
std::wstring g_pendingReport;
bool g_marked = false;   // MarkReady 只生效一次（主菜单每次刷新都会进来）

std::string Narrow(const std::wstring& s) {
    if (s.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(),
                                      nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.c_str(), (int)s.size(), out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring ExeBaseName() {
    wchar_t buf[MAX_PATH * 4]{};
    const DWORD len = GetModuleFileNameW(nullptr, buf, (DWORD)(sizeof(buf) / sizeof(buf[0])));
    if (len == 0 || len >= sizeof(buf) / sizeof(buf[0])) return L"unknown";
    const std::wstring full(buf, len);
    const size_t slash = full.find_last_of(L"\\/");
    return slash == std::wstring::npos ? full : full.substr(slash + 1);
}

// <exe目录>\Civ6DllLoader\boot_<exe名>.state
// DX11/DX12 天然分成两个文件：两个 exe 共用一个会互相打断对方的连续计数。
//
// 用函数内 static（C++11 起首次初始化线程安全）：Begin() 在工作线程用、MarkReady()
// 在游戏线程用，普通全局变量会构成数据竞争。空串表示路径解析失败。
const std::wstring& StatePath() {
    static const std::wstring path = [] {
        const std::wstring ini = CfgIni::ConfigPath();
        if (ini.empty()) return std::wstring{};
        const size_t slash = ini.find_last_of(L"\\/");
        if (slash == std::wstring::npos) return std::wstring{};
        const std::wstring dir = ini.substr(0, slash);
        SHCreateDirectoryExW(nullptr, dir.c_str(), nullptr);
        return dir + L"\\boot_" + ExeBaseName() + L".state";
    }();
    return path;
}

State ReadState(const std::wstring& path) {
    State st;
    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) return st;
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        std::string s(line);
        while (!s.empty() && (s.back() == '\n' || s.back() == '\r')) s.pop_back();
        if (s.rfind("phase=", 0) == 0) {
            const std::string v = s.substr(6);
            st.phase.assign(v.begin(), v.end());
        } else if (s.rfind("streak=", 0) == 0) {
            st.streak = atoi(s.c_str() + 7);
            if (st.streak < 0) st.streak = 0;
        }
    }
    fclose(f);
    st.existed = true;
    return st;
}

// 先写临时文件再原子替换：中途断电不会留下半行内容把计数读错。
bool WriteState(const std::wstring& path, const wchar_t* phase, int streak) {
    const std::wstring tmp = path + L".tmp";
    FILE* f = nullptr;
    if (_wfopen_s(&f, tmp.c_str(), L"wb") != 0 || !f) return false;
    fwprintf(f, L"phase=%ls\nstreak=%d\n", phase, streak);
    fclose(f);
    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
}

void AppendReport(const wchar_t* fmt, ...) {
    wchar_t buf[1024]{};
    va_list args;
    va_start(args, fmt);
    vswprintf_s(buf, fmt, args);
    va_end(args);
    if (!g_pendingReport.empty()) g_pendingReport += L" | ";
    g_pendingReport += buf;
}

constexpr wchar_t kDialogTitle[] = L"Civ6 DLL Loader — 启动崩溃检测";

bool AskDisableGlobal(int streak) {
    if (ProtonCompat::SuppressModalPopups()) {
        AppendReport(L"Wine/Proton 或 CIV6_NO_POPUPS 下跳过禁用 Global 弹窗 (streak=%d)", streak);
        return false;
    }
    wchar_t msg[1400]{};
    swprintf_s(msg,
        L"★ 检测到连续 %d 次启动崩溃 ★\n\n"
        L"Loader 在进入主菜单之前崩溃了 %d 次，最可能是 Global 插件导致的。\n"
        L"是否先禁用 Global 插件（ENABLE_GLOBAL=false）再试？\n\n"
        L"★ Startup crashed %d times in a row ★\n\n"
        L"The loader crashed %d times before reaching the main menu.\n"
        L"A Global plugin is the most likely cause.\n"
        L"Disable Global plugins (ENABLE_GLOBAL=false) and try again?\n\n"
        L"选「是」= 禁用；选「否」= 什么都不做。\n"
        L"Yes = disable; No = change nothing.",
        streak, streak, streak, streak);
    const int r = MessageBoxW(nullptr, msg, kDialogTitle,
        MB_YESNO | MB_ICONWARNING | MB_SYSTEMMODAL | MB_TOPMOST | MB_SETFOREGROUND);
    return r == IDYES;
}

bool AskUninstall(int streak) {
    if (ProtonCompat::SuppressModalPopups()) {
        AppendReport(L"Wine/Proton 或 CIV6_NO_POPUPS 下跳过卸载弹窗 (streak=%d)", streak);
        return false;
    }
    wchar_t msg[1400]{};
    swprintf_s(msg,
        L"★ 检测到连续 %d 次启动崩溃 ★\n\n"
        L"禁用 Global 插件后仍在崩溃，问题可能出在 Loader 本身。\n"
        L"是否卸载 Loader？（改名为 winmm_Old.dll，下次启动生效）\n\n"
        L"★ Startup crashed %d times in a row ★\n\n"
        L"Still crashing after disabling Global plugins.\n"
        L"The loader itself may be at fault.\n"
        L"Uninstall the loader (renamed to winmm_Old.dll, effective next start)?\n\n"
        L"选「是」= 卸载；选「否」= 什么都不做。\n"
        L"Yes = uninstall; No = change nothing.",
        streak, streak);
    const int r = MessageBoxW(nullptr, msg, kDialogTitle,
        MB_YESNO | MB_ICONWARNING | MB_SYSTEMMODAL | MB_TOPMOST | MB_SETFOREGROUND);
    return r == IDYES;
}

}  // namespace

void BootGuard::Begin() {
    const std::wstring& path = StatePath();
    if (path.empty()) {
        AppendReport(L"状态文件路径解析失败，崩溃检测本次不生效");
        return;
    }

    const State st = ReadState(path);
    int streak = 0;
    if (st.existed && st.phase == kPhaseBoot) {
        // 上次写了"启动中"却没走到 MarkReady(ready) 就没了 -> 那次是启动期崩溃。
        streak = st.streak + 1;
        AppendReport(L"上次启动未进入主菜单，连续崩溃 %d 次", streak);
    } else if (st.existed) {
        AppendReport(L"上次启动正常（已进入主菜单），计数归零");
    } else {
        AppendReport(L"首次启动，无历史记录");
    }

    // 先落新的"启动中"标记：接下来任何一步崩掉，下次都能被算到。
    if (!WriteState(path, kPhaseBoot, streak)) {
        AppendReport(L"状态文件写入失败，本次不计数");
        return;
    }

    // 提示层级的选择：
    //   streak < 2                      -> 不打扰
    //   streak >= 2 且 Global 仍启用     -> 提议禁用 Global（这是最可能的原因，先试它）
    //   streak >= 3                     -> 提议卸载
    //   streak >= 2 但 Global 已禁用     -> 提议卸载（插件已排除，不能反复劝同一件事）
    //
    // 为什么"已禁用就跳过禁用提示"：用户上次已经照做关掉了插件，再弹一次同样的窗既无效又烦人，
    // 而且此时最该问的就是"要不要干脆卸载 loader"。
    // 注意：Begin() 早于 CfgIni::EnsureExists()，ini 可能还不存在。
    // ReadGlobalEnabled() 对"缺失"是 fail-closed 的 false，若不区分就会把
    // "没配置文件"误判成"用户已禁用"，从而第一次就劝人卸载。
    const std::wstring& iniPath = CfgIni::ConfigPath();
    const bool iniExists = !iniPath.empty() &&
                           GetFileAttributesW(iniPath.c_str()) != INVALID_FILE_ATTRIBUTES;
    const bool globalEnabled = !iniExists || CfgIni::ReadGlobalEnabled();
    const bool offerUninstall =
        (streak >= kStreakUninstall) || (streak >= kStreakDisableGlobal && !globalEnabled);

    if (offerUninstall) {
        AppendReport(L"达到阈值 %d（Global 已%s），弹窗询问是否卸载",
            kStreakUninstall, globalEnabled ? L"启用" : L"禁用");
        if (AskUninstall(streak)) {
            DWORD err = 0;
            if (LoaderUsage::UninstallSelf(LoaderCore::ProxyModuleHandle(), err)) {
                AppendReport(L"用户选择卸载：已改名，下次启动不再加载");
                WriteState(path, kPhaseReady, 0);   // 已卸载，计数不必再攒
            } else {
                AppendReport(L"卸载失败 err=%lu", (unsigned long)err);
            }
        } else {
            AppendReport(L"用户选择不卸载");
        }
    } else if (streak >= kStreakDisableGlobal) {
        AppendReport(L"达到阈值 %d，弹窗询问是否禁用 Global 插件", kStreakDisableGlobal);
        if (AskDisableGlobal(streak)) {
            if (CfgIni::WriteGlobalEnabled(false)) {
                // 处置已生效：计数必须清零。
                // 否则下次启动读到 streak=2 会直接跳到"卸载 Loader"提示，
                // 用户刚按提示关掉插件，转头又被劝去卸载，等于没给他验证的机会。
                // 清零后这次处置本身就是一次"新的尝试"：再崩才重新从 1 数起。
                WriteState(path, kPhaseBoot, 0);
                AppendReport(L"已禁用 Global 插件（ENABLE_GLOBAL=false），计数清零");
            } else {
                AppendReport(L"禁用 Global 插件写入失败，计数保留");
            }
        } else {
            AppendReport(L"用户选择不禁用");
        }
    }
}

void BootGuard::Report() {
    if (g_pendingReport.empty()) return;
    const std::wstring& path = StatePath();
    if (!path.empty()) Logger::Log("BootGuard: state=%s", Narrow(path).c_str());
    Logger::Warn("BootGuard: %s", Narrow(g_pendingReport).c_str());
    g_pendingReport.clear();
}

void BootGuard::MarkReady() {
    if (g_marked) return;
    g_marked = true;
    const std::wstring& path = StatePath();
    if (path.empty()) return;
    if (WriteState(path, kPhaseReady, 0)) {
        Logger::Log("BootGuard: 主菜单 UI 已注入，监控窗口关闭，连续崩溃计数归零");
    } else {
        Logger::Warn("BootGuard: 主菜单已就绪，但状态文件写入失败");
    }
}
