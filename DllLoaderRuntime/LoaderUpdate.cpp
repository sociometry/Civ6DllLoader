#include "pch.h"
#include "LoaderUpdate.h"
#include "../common/LoaderProtocol.h"
#include "../common/ModScan.h"
#include "../common/EnabledMods.h"
#include "../common/RestartGame.h"
#include "../common/RuntimePackage.h"
#include "../common/Logger.h"
#include "../common/ProtonCompat.h"

#include <algorithm>
#include <cwchar>
#include <string>
#include <vector>

#pragma comment(lib, "user32.lib")

namespace LoaderUpdate {

namespace {

struct RuntimeCandidate {
    std::wstring path;
    uint32_t version = 0;
};

// 自身模块句柄 + 全路径（即 exe 目录\winmm.dll），并推导 exe 目录。
// 判据是自身文件名不是 winmm.dll（开发中直接加载、被别的宿主加载、或以历史代理名
// version.dll 运行）→ 返回 false 直接退出。
//
// 为什么"以 version.dll 身份运行"要退出而不是就地自更新：那种会话的职责是把自己迁到
// winmm.dll（见 LegacyProxyMigration），在旧名字上做自更新只会把新文件继续装在旧名字上。
bool GetSelfPath(std::wstring& outPath, std::wstring& outExeDir) {
    HMODULE hSelf = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&CheckAndApplyUpdate), &hSelf)) {
        Logger::Error("LoaderUpdate: GetModuleHandleExW failed err=%lu", GetLastError());
        return false;
    }

    wchar_t buf[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(hSelf, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        Logger::Error("LoaderUpdate: GetModuleFileNameW failed err=%lu", GetLastError());
        return false;
    }
    outPath.assign(buf, n);

    const size_t slash = outPath.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return false;
    }
    outExeDir = outPath.substr(0, slash);

    const std::wstring fileName = outPath.substr(slash + 1);
    return _wcsicmp(fileName.c_str(), CIV6_DLL_LOADER_PROXY_FILENAMEW) == 0;
}

// 路径比较统一走 common/EnabledMods.h 的 NormalizePath（weakly_canonical + 小写 + 反斜杠）。
// 不要在这里再写一份"看起来一样"的实现：多一份就多一种"同一条路径被判成不同"的漂移
//（典型的坑是符号链接 / 8.3 短名 / 大小写差异）。
bool IsSamePath(const std::wstring& a, const std::wstring& b) {
    const std::wstring na = EnabledMods::NormalizePath(a);
    const std::wstring nb = EnabledMods::NormalizePath(b);
    // 规范化失败会返回空串，那是"不知道"而不是"同一条路径"：空 == 空 若当相等，
    // 两条不同的候选会被误判成自身而剔出候选池，宁可都留下让调用方自己判断。
    if (na.empty() || nb.empty()) return false;
    return na == nb;
}

// 选举：版本大者优先；同版本路径字典序小者优先。
bool BetterThan(const RuntimeCandidate& a, const RuntimeCandidate& b) {
    if (a.version != b.version) return a.version > b.version;
    return a.path < b.path;
}

}  // namespace

void CheckAndApplyUpdate() {
    if (ProtonCompat::IsWine()) {
        // Under Wine/Proton, winmm.dll is a Proton-specific proxy; never overwrite it with
        // a Windows-only Workshop runtime carrying \\.\GLOBALROOT forwarders.
        Logger::Log("LoaderUpdate: skipped on Wine/Proton (managed by Proton install)");
        return;
    }
    // a. 自身路径与 exe 目录（文件名非 winmm.dll 的异常场合直接退出）
    std::wstring selfPath, exeDir;
    if (!GetSelfPath(selfPath, exeDir)) {
        return;
    }
    Logger::Log("LoaderUpdate: self=%ls", selfPath.c_str());

    const std::wstring oldPath = exeDir + L"\\" CIV6_DLL_LOADER_PROXY_OLD_FILENAMEW;
    const std::wstring tmpPath = exeDir + L"\\" CIV6_DLL_LOADER_PROXY_TMP_FILENAMEW;
    const std::wstring dllPath = exeDir + L"\\" CIV6_DLL_LOADER_PROXY_FILENAMEW;

    // a2. 每次启动清掉上一版残留（仅清理 + 日志，不弹窗）：
    //     winmm_Old.dll    = 本会话是自更新 / 接管外来 winmm.dll 之后的首次运行；
    //     version_Old.dll  = 从旧代理名 version.dll 迁移过来的机器留下的旧 loader 备份。
    //     两者都只是"被顶掉的旧文件"：进程内没有任何人加载这两个名字（exe 只静态导入
    //     winmm.dll 与 version.dll），留着不清理只会让用户以为还存在两条安装。
    const wchar_t* staleNames[] = {CIV6_DLL_LOADER_PROXY_OLD_FILENAMEW,
                                   CIV6_DLL_LOADER_LEGACY_PROXY_OLD_FILENAMEW};
    for (const wchar_t* stale : staleNames) {
        const std::wstring stalePath = exeDir + L"\\" + stale;
        if (GetFileAttributesW(stalePath.c_str()) == INVALID_FILE_ATTRIBUTES) continue;
        if (!DeleteFileW(stalePath.c_str())) {
            Logger::Error("LoaderUpdate: delete %ls failed err=%lu, will retry next run",
                stale, GetLastError());
        } else {
            Logger::Log("LoaderUpdate: removed stale %ls (post-update cleanup)", stale);
        }
    }

    // b. 扫描各内容根（Documents Mods / Steam Workshop）的候选，排除自身。
    //    注意 FindRuntimeCandidates【故意】不按 Mod 启用集过滤（安装/自更新只比版本），
    //    与"插件只从启用的 Mod 加载"是两条独立通路。
    const std::vector<std::wstring> candidates = ModScan::FindRuntimeCandidates();
    std::vector<std::wstring> pool;
    pool.reserve(candidates.size());
    for (const auto& c : candidates) {
        if (!IsSamePath(c, selfPath)) {
            pool.push_back(c);
        }
    }
    Logger::Log("LoaderUpdate: candidates=%zu (self excluded=%zu)", pool.size(), candidates.size() - pool.size());

    // c. 探测版本并选举最高版本
    RuntimeCandidate best;
    size_t probed = 0;
    for (const auto& p : pool) {
        uint32_t v = 0;
        if (!RuntimePackage::ProbeVersion(p, v)) {
            continue;
        }
        ++probed;
        RuntimeCandidate cand{p, v};
        if (best.path.empty() || BetterThan(cand, best)) {
            best = cand;
        }
    }
    Logger::Log("LoaderUpdate: probed=%zu best=%ls v=0x%08X",
        probed, best.path.empty() ? L"(none)" : best.path.c_str(), best.version);

    // d. 当选版本 <= 当前运行版本 → 结束
    if (best.path.empty() || best.version <= kLoaderRuntimeVersion) {
        Logger::Log("LoaderUpdate: no newer runtime (best=0x%08X current=0x%08X)",
            best.path.empty() ? 0u : best.version, kLoaderRuntimeVersion);
        return;
    }

    // e. 完成临时文件复制和静态校验后才改动当前安装；发布失败由共享流程恢复备份。
    if (!RuntimePackage::StageCandidate(best.path, tmpPath, best.version)) {
        Logger::Error("LoaderUpdate: staging failed; current installation unchanged");
        return;
    }
    if (!RuntimePackage::PublishStaged(tmpPath, dllPath, oldPath)) {
        return;
    }
    Logger::Log("LoaderUpdate: update applied new version=0x%08X (restart to take effect)", best.version);

    // 5) 双语提示弹窗（唯一允许弹窗的成功路径）——醒目样式 + 显示旧→新版本
    const uint32_t major = best.version >> 16;
    const uint32_t minor = (best.version >> 8) & 0xFF;
    const uint32_t patch = best.version & 0xFF;
    const uint32_t cmajor = kLoaderRuntimeVersion >> 16;
    const uint32_t cminor = (kLoaderRuntimeVersion >> 8) & 0xFF;
    const uint32_t cpatch = kLoaderRuntimeVersion & 0xFF;
    wchar_t msg[512];
    swprintf(msg, 512,
        L"★ Civ6 DLL Loader 已更新：v%u.%u.%u → v%u.%u.%u，点击确定立即重启游戏。★\n"
        L"★ Civ6 DLL Loader updated: v%u.%u.%u -> v%u.%u.%u. Click OK to restart the game now. ★",
        cmajor, cminor, cpatch, major, minor, patch,
        cmajor, cminor, cpatch, major, minor, patch);
    if (!ProtonCompat::SuppressModalPopups()) {
        MessageBoxW(nullptr, msg, L"Civ6 DLL Loader — Update Ready",
            MB_OK | MB_ICONWARNING | MB_SYSTEMMODAL | MB_TOPMOST | MB_SETFOREGROUND);
    }
    if (!RestartGame::LaunchAndExit()) {
        Logger::Error("LoaderUpdate: restart failed err=%lu; session continues", GetLastError());
    }
}

}  // namespace LoaderUpdate
