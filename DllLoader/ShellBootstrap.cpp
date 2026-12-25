#include "pch.h"
#include "ShellBootstrap.h"
#include "../common/LoaderProtocol.h"
#include "../common/ModScan.h"
#include "../common/RestartGame.h"
#include "../common/RuntimePackage.h"
#include "../common/Logger.h"
#include "../common/ProtonCompat.h"

#include <algorithm>
#include <string>
#include <vector>

#pragma comment(lib, "user32.lib")

namespace ShellBootstrap {

namespace {

struct RuntimeCandidate {
    std::wstring path;
    std::wstring proxyPath;   // non-empty when sibling Civ6DllLoader.proxy.dll matches version
    uint32_t version = 0;
    bool hasSplitProxy = false;
};

// ---- 路径辅助：按需增长缓冲，绝不把 MAX_PATH 截断当成成功 ----
// 这两个 API 的坑：GetModuleFileNameW 截断时返回缓冲区大小（不设 last error）；
// GetFullPathNameW 缓冲区不足时返回**所需长度**（> 0）。只判 "> 0" 就会把截断/残缺内容
// 当成功继续用（拼出的路径随即被 LoadLibraryExW 拿去加载）。这里统一改成"不够就翻倍重试"。
constexpr DWORD kMaxPathChars = 32768;   // 与长路径上限对齐，纯防御

bool GetModuleFileNameChecked(HMODULE module, std::wstring& out) {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        const DWORD n = GetModuleFileNameW(module, buf.data(), static_cast<DWORD>(buf.size()));
        if (n == 0) return false;
        if (n < buf.size()) {
            buf.resize(n);
            out = std::move(buf);
            return true;
        }
        if (buf.size() >= kMaxPathChars) return false;
        buf.resize(buf.size() * 2, L'\0');
    }
}

bool GetFullPathChecked(const std::wstring& path, std::wstring& out) {
    std::wstring buf(MAX_PATH, L'\0');
    for (;;) {
        const DWORD n = GetFullPathNameW(path.c_str(), static_cast<DWORD>(buf.size()),
            buf.data(), nullptr);
        if (n == 0) return false;
        if (n < buf.size()) {
            buf.resize(n);
            out = std::move(buf);
            return true;
        }
        if (buf.size() >= kMaxPathChars) return false;
        buf.resize(buf.size() * 2, L'\0');
    }
}

HMODULE LoadModuleFromPath(const std::wstring& path) {
    return LoadLibraryExW(path.c_str(), nullptr,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
}

bool BetterThan(const RuntimeCandidate& a, const RuntimeCandidate& b) {
    if (a.version != b.version) return a.version > b.version;
    // Prefer split-proxy packages over legacy monolithic packages of the same version.
    if (a.hasSplitProxy != b.hasSplitProxy) return a.hasSplitProxy;
    // Stable tie-break: lexicographically smaller path wins.
    return a.path < b.path;
}

std::wstring SiblingPath(const std::wstring& filePath, const wchar_t* fileName) {
    const size_t slash = filePath.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    return filePath.substr(0, slash + 1) + fileName;
}

bool IsThinProxyFile(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad)) return false;
    if (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) return false;
    const uint64_t size = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
    return size > 0 && size < 512u * 1024u;
}

// 退役旧代理名 version.dll：**只有确认那是我们的 loader 才动**。
//
// 1.0.x 及更早的 build 把 runtime 装成 exe 目录的 version.dll。升级到 winmm.dll 之后，
// 那两个文件同时存在就意味着下次启动会有两个 loader 同时进同一个进程（version.dll 在
// 静态导入表第 8 项、winmm.dll 在第 15 项），两套 hook/日志互相踩踏。
// 所以安装成功后必须把这个旧名字退役掉：改成 version_Old.dll，由 LoaderUpdate 的清理段
// 在下一个会话删掉。此时它可能正被映像映射（本进程里 version.dll 被加载过），
// 重命名对已映射映像可行；失败只留日志 —— winmm.dll 已经就位，顶多下个会话多一次迁移。
//
// 外来 version.dll（别的注入工具的代理、或系统原生 version.dll 被复制进来）一律不碰：
// 它属于别人，改名/删除等于破坏对方的安装，而我们改用 winmm.dll 后与它并不冲突。
bool RetireLegacyProxy(const std::wstring& legacyDll, const std::wstring& legacyOld) {
    uint32_t version = 0;
    if (!RuntimePackage::ProbeVersionIncludingLoaded(legacyDll, version)) {
        return false;
    }
    if (GetFileAttributesW(legacyOld.c_str()) != INVALID_FILE_ATTRIBUTES &&
        !DeleteFileW(legacyOld.c_str())) {
        Logger::Error("InstallLoaderIfMissing: clear stale %ls failed err=%lu; legacy proxy kept",
            legacyOld.c_str(), GetLastError());
        return false;
    }
    if (!MoveFileW(legacyDll.c_str(), legacyOld.c_str())) {
        Logger::Error("InstallLoaderIfMissing: retire legacy proxy %ls failed err=%lu; "
                    "both proxies exist, next session migrates the legacy one",
            legacyDll.c_str(), GetLastError());
        return false;
    }
    Logger::Log("InstallLoaderIfMissing: retired legacy proxy version.dll -> %ls (v=0x%08X)",
        legacyOld.c_str(), version);
    return true;
}

// Full path of the running process executable (e.g. ...\CivilizationVI.exe).
std::wstring GetProcessExePath() {
    std::wstring path;
    return GetModuleFileNameChecked(nullptr, path) ? path : std::wstring{};
}

}  // namespace

HMODULE LoadRealGameCore() {
    // Prefer an already-mapped module (export forwarders often load it by basename).
    if (HMODULE existing = GetModuleHandleW(L"GameCore_XP2_FinalRelease.dll")) {
        std::wstring path;
        if (GetModuleFileNameChecked(existing, path)) {
            if (HMODULE bumped = LoadModuleFromPath(path)) {
                return bumped;
            }
        }
    }

    // Resolve from CivilizationVI.exe dir: Base\Binaries\Win64Steam (or Win64) -> DLC\Expansion2\...
    std::wstring exePath;
    if (GetModuleFileNameChecked(nullptr, exePath)) {
        const size_t slash = exePath.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            const std::wstring dir = exePath.substr(0, slash);
            const std::wstring candidate =
                dir + L"\\..\\..\\..\\DLC\\Expansion2\\Binaries\\Win64\\GameCore_XP2_FinalRelease.dll";
            std::wstring full;
            if (GetFullPathChecked(candidate, full)) {
                if (HMODULE gameCore = LoadModuleFromPath(full)) {
                    return gameCore;
                }
                Logger::Error("LoadRealGameCore absolute failed: %ls (err=%lu)", full.c_str(), GetLastError());
            }
        }
    }

    Logger::Error("Failed to load real GameCore_XP2_FinalRelease.dll (err=%lu)", GetLastError());
    return nullptr;
}

bool InstallLoaderIfMissing() {
    // 只在【成功装好、或已确认我们的 loader 在位】时才记住结果并短路后续调用；
    // 任何失败都不置位，下次调用（同一会话内游戏可能重建 game context）还会重试。
    //
    // 原实现是"进入函数就置 s_attempted = true"，于是首次因 winmm.tmp 被占用之类
    // 的原因失败后，整个进程生命周期内再也不试，也再不去看磁盘状态 —— 无法自愈。
    static bool s_installed = false;
    if (s_installed) return true;

    // a. Compute the exe directory from the current process image.
    const std::wstring exePath = GetProcessExePath();
    const size_t slash = exePath.find_last_of(L"\\/");
    if (exePath.empty() || slash == std::wstring::npos) {
        Logger::Error("InstallLoaderIfMissing: cannot resolve exe directory (path=%ls)", exePath.c_str());
        return false;
    }
    const std::wstring exeDir = exePath.substr(0, slash);
    const std::wstring proxyDll = exeDir + L"\\" CIV6_DLL_LOADER_PROXY_FILENAMEW;
    const std::wstring proxyOld = exeDir + L"\\" CIV6_DLL_LOADER_PROXY_OLD_FILENAMEW;
    const std::wstring proxyTmp = exeDir + L"\\" CIV6_DLL_LOADER_PROXY_TMP_FILENAMEW;
    const std::wstring runtimeDll = exeDir + L"\\" CIV6_DLL_LOADER_RUNTIME_FILENAMEW;
    const std::wstring runtimeOld = exeDir + L"\\" CIV6_DLL_LOADER_RUNTIME_OLD_FILENAMEW;
    const std::wstring runtimeTmp = exeDir + L"\\" CIV6_DLL_LOADER_RUNTIME_TMP_FILENAMEW;
    const std::wstring legacyDll = exeDir + L"\\" CIV6_DLL_LOADER_LEGACY_PROXY_FILENAMEW;
    const std::wstring legacyOld = exeDir + L"\\" CIV6_DLL_LOADER_LEGACY_PROXY_OLD_FILENAMEW;

    // b. 已安装判定：判据不是"文件存在"，而是"那个文件是不是 Civ6DllLoader"。
    //    与下面 c 步筛选候选用的是同一套判据（x64 PE 校验 + RCDATA 105 的 magic/format）。
    //
    //    为什么不能只看 GetFileAttributesW：按 §1.1，我们的 Loader 在位时薄壳根本不会被加载
    //    （LoadDLL detour 把槽位改写成官方 DLL）。所以薄壳能跑到这里、又发现 winmm.dll 存在，
    //    那个文件几乎必然【不是】我们的 —— winmm.dll 同样是各种工具喜欢借用的代理名。
    //    只看文件存在会把外来代理当成"已装好"而静默跳过，表现为"mod 不生效"且只留一行日志。
    //
    //    为什么用 IncludingLoaded 变体而不是 ProbeVersion：游戏 exe 静态导入 winmm.dll，
    //    我们自己的 loader 在位时该文件【必然已被代码映射】，ProbeLocked 的 (module & 3) != 0
    //    严格判据会因此不成立，从而把【我们自己的 loader】也误判成外来文件。放宽这一点后，
    //    真正区分"是不是我们的"落到资源本身：我们的 loader 有 RCDATA 105 且 magic/format
    //    正确；外来代理（含 System32 原生 winmm.dll）没有这个资源。
    const DWORD attr = GetFileAttributesW(proxyDll.c_str());
    const bool exists = (attr != INVALID_FILE_ATTRIBUTES);
    const bool isDir = exists && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;

    const DWORD rtAttr = GetFileAttributesW(runtimeDll.c_str());
    const bool rtExists = (rtAttr != INVALID_FILE_ATTRIBUTES);
    const bool rtIsDir = rtExists && (rtAttr & FILE_ATTRIBUTE_DIRECTORY) != 0;

    uint32_t installedVersion = 0;
    const bool proxyOurs = !isDir && exists &&
        RuntimePackage::ProbeVersionIncludingLoaded(proxyDll, installedVersion);
    uint32_t installedRuntimeVersion = 0;
    const bool runtimeOurs = !rtIsDir && rtExists &&
        RuntimePackage::ProbeVersionIncludingLoaded(runtimeDll, installedRuntimeVersion);
    const bool proxyIsThin = proxyOurs && IsThinProxyFile(proxyDll);

    // On Wine/Proton, if a legacy monolithic winmm.dll (no split runtime) is present without
    // thin proxy, check whether a split-proxy candidate is available so Workshop can upgrade it.
    if (proxyOurs && (!proxyIsThin || runtimeOurs) &&
        !(ProtonCompat::IsWine() && !proxyIsThin)) {
        // 是我们的 Loader 且结构完整 -> 零动作（不复制、不弹窗）。版本落后由 runtime 侧自更新负责。
        // 旧代理名 version.dll 若也是我们的（薄壳装好 winmm 但退役失败的机器），在这里补一次退役。
        Logger::Log("InstallLoaderIfMissing: our loader already installed v=0x%08X (split=%d): %ls",
            installedVersion, proxyIsThin ? 1 : 0, proxyDll.c_str());
        RetireLegacyProxy(legacyDll, legacyOld);
        s_installed = true;
        return s_installed;
    }

    if (isDir || rtIsDir) {
        Logger::Error("InstallLoaderIfMissing: target path is a directory; cannot install");
        return false;
    }

    // 存在但不是我们的（或需要修复/从单 DLL 升级为薄代理）-> 走带备份原子替换流程。
    const bool foreignPresent = exists;
    if (foreignPresent && !proxyOurs) {
        Logger::Error("InstallLoaderIfMissing: [WARN] %ls exists but is not Civ6DllLoader "
                    "(foreign winmm.dll proxy or unrelated file); will back it up and take over",
            proxyDll.c_str());
    } else if (proxyIsThin && !runtimeOurs) {
        Logger::Error("InstallLoaderIfMissing: thin %ls present without valid %ls; repairing split install",
            proxyDll.c_str(), runtimeDll.c_str());
    } else if (proxyOurs && ProtonCompat::IsWine() && !proxyIsThin) {
        Logger::Error("InstallLoaderIfMissing: monolithic %ls found under Wine/Proton; checking for split-proxy upgrade",
            proxyDll.c_str());
    }

    // 旧代理名上是不是我们的 loader：决定 f 步要不要退役它。这里只探一次，探不到就当外来文件。
    // 只记日志：这条路上薄壳是被加载了才跑到这里的，说明 version.dll 没被引擎加载 ——
    // 正是"某些机器上 version.dll 代理不上"的那批机器，换 winmm.dll 才是修好它们的手段。
    uint32_t legacyVersion = 0;
    if (RuntimePackage::ProbeVersionIncludingLoaded(legacyDll, legacyVersion)) {
        Logger::Error("InstallLoaderIfMissing: legacy proxy %ls is ours (v=0x%08X) but the engine did "
                    "not load it; installing %ls instead and retiring it",
            legacyDll.c_str(), legacyVersion, proxyDll.c_str());
    }

    // c. Collect candidates from the scan roots (Documents Mods / Steam Workshop).
    //    FindRuntimeCandidates deliberately does NOT filter by
    //    mod-enabled state - installation elects by version only (RCDATA 105), which is a
    //    separate path from "plugins load only from enabled mods". Probe versions, elect the
    //    highest (tie -> split-proxy > monolithic -> lexicographically smaller path).
    const auto paths = ModScan::FindRuntimeCandidates();
    Logger::Error("InstallLoaderIfMissing: found %zu runtime candidate(s)", paths.size());

    std::vector<RuntimeCandidate> ranked;
    ranked.reserve(paths.size());
    for (const auto& path : paths) {
        uint32_t version = 0;
        if (!RuntimePackage::ProbeVersion(path, version)) continue;
        RuntimeCandidate cand;
        cand.path = path;
        cand.version = version;

        const std::wstring siblingProxy = SiblingPath(path, CIV6_DLL_LOADER_PROXY_PACKAGE_FILENAMEW);
        uint32_t proxyVersion = 0;
        if (!siblingProxy.empty() &&
            GetFileAttributesW(siblingProxy.c_str()) != INVALID_FILE_ATTRIBUTES &&
            RuntimePackage::ProbeVersion(siblingProxy, proxyVersion) &&
            proxyVersion == version) {
            cand.proxyPath = siblingProxy;
            cand.hasSplitProxy = true;
        }
        Logger::Error("InstallLoaderIfMissing: candidate %ls version=0x%08X splitProxy=%d",
            path.c_str(), version, cand.hasSplitProxy ? 1 : 0);
        ranked.push_back(std::move(cand));
    }

    if (ranked.empty()) {
        // No usable candidate -> silent + log only (never a message box).
        Logger::Error("InstallLoaderIfMissing: no usable Civ6DllLoader.runtime.dll found; loader stays missing");
        return false;
    }
    std::sort(ranked.begin(), ranked.end(), BetterThan);
    const RuntimeCandidate& best = ranked.front();
    Logger::Error("InstallLoaderIfMissing: elected %ls (version=0x%08X splitProxy=%d)",
        best.path.c_str(), best.version, best.hasSplitProxy ? 1 : 0);

    // If a monolithic loader was already installed under Wine/Proton and no split-proxy candidate
    // exists, leave the existing installation intact.
    if (proxyOurs && !proxyIsThin && !best.hasSplitProxy) {
        Logger::Log("InstallLoaderIfMissing: no split-proxy candidate found; keeping existing monolithic %ls",
            proxyDll.c_str());
        RetireLegacyProxy(legacyDll, legacyOld);
        s_installed = true;
        return s_installed;
    }

    // d. Stage & atomically publish.
    //    Split-proxy mode: install Civ6DllLoader.runtime.dll FIRST, then thin winmm.dll proxy,
    //    so winmm.dll is never observed without its companion runtime on disk.
    //    Legacy monolithic mode: copy Civ6DllLoader.runtime.dll directly as winmm.dll.
    if (best.hasSplitProxy) {
        if (!RuntimePackage::StageCandidate(best.path, runtimeTmp, best.version)) {
            Logger::Error("InstallLoaderIfMissing: staging runtime failed for %ls", best.path.c_str());
            return false;
        }
        if (!RuntimePackage::StageCandidate(best.proxyPath, proxyTmp, best.version)) {
            DeleteFileW(runtimeTmp.c_str());
            Logger::Error("InstallLoaderIfMissing: staging split proxy failed for %ls", best.proxyPath.c_str());
            return false;
        }

        if (rtExists) {
            if (!RuntimePackage::PublishStaged(runtimeTmp, runtimeDll, runtimeOld)) {
                DeleteFileW(proxyTmp.c_str());
                Logger::Error("InstallLoaderIfMissing: publishing %ls failed", runtimeDll.c_str());
                return false;
            }
        } else {
            if (!RuntimePackage::PublishStaged(runtimeTmp, runtimeDll)) {
                DeleteFileW(proxyTmp.c_str());
                Logger::Error("InstallLoaderIfMissing: initial publish of %ls failed", runtimeDll.c_str());
                return false;
            }
            DeleteFileW(runtimeOld.c_str());
        }

        if (foreignPresent) {
            if (!RuntimePackage::PublishStaged(proxyTmp, proxyDll, proxyOld)) {
                Logger::Error("InstallLoaderIfMissing: publishing split proxy %ls failed", proxyDll.c_str());
                return false;
            }
            Logger::Error("InstallLoaderIfMissing: replaced %ls with split proxy (previous file moved to %ls)",
                proxyDll.c_str(), proxyOld.c_str());
        } else {
            if (!RuntimePackage::PublishStaged(proxyTmp, proxyDll)) {
                return false;
            }
            DeleteFileW(proxyOld.c_str());
        }
        Logger::Log("InstallLoaderIfMissing: installed split-proxy %ls + %ls -> %ls",
            best.proxyPath.c_str(), best.path.c_str(), exeDir.c_str());
    } else {
        if (!RuntimePackage::StageCandidate(best.path, proxyTmp, best.version)) {
            Logger::Error("InstallLoaderIfMissing: staging failed for %ls", best.path.c_str());
            return false;
        }

        if (foreignPresent) {
            if (!RuntimePackage::PublishStaged(proxyTmp, proxyDll, proxyOld)) {
                Logger::Error("InstallLoaderIfMissing: takeover of foreign winmm.dll failed; "
                            "original file left in place (or restored)");
                return false;
            }
            Logger::Error("InstallLoaderIfMissing: took over foreign winmm.dll "
                        "(previous file moved to %ls)", proxyOld.c_str());
        } else {
            // 首次安装：目录里没有 winmm.dll，用不带备份的发布（MoveFileW，不覆盖已有文件）。
            if (!RuntimePackage::PublishStaged(proxyTmp, proxyDll)) {
                return false;
            }
            // 此时 winmm_Old.dll 只可能是上次自更新/接管的残留，且本次发布没用它 → 清掉。
            DeleteFileW(proxyOld.c_str());
        }
        Logger::Log("InstallLoaderIfMissing: installed %ls -> %ls", best.path.c_str(), proxyDll.c_str());
    }

    // f. 退役旧代理名：只有确认那是我们的 loader 才动（外来 version.dll 一律不碰）。
    //    这一步失败也不回滚 —— winmm.dll 已经就位，顶多下个会话多一份旧副本要被迁移。
    RetireLegacyProxy(legacyDll, legacyOld);

    if (!ProtonCompat::SuppressModalPopups()) {
        MessageBoxW(nullptr,
            L"Civ6 DLL Loader 已安装，点击确定立即重启游戏。\nCiv6 DLL Loader installed. Click OK to restart the game now.",
            L"Civ6 DLL Loader",
            MB_OK | MB_ICONINFORMATION | MB_TOPMOST | MB_SETFOREGROUND);
    }
    if (!RestartGame::LaunchAndExit()) {
        Logger::Error("InstallLoaderIfMissing: restart failed err=%lu; session continues", GetLastError());
    }

    s_installed = true;
    return s_installed;
}

}  // namespace ShellBootstrap
