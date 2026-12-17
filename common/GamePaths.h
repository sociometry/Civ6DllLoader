#pragma once
#include <Windows.h>
#include <shlobj.h>
#include <filesystem>
#include <string>

namespace GamePaths {

// 看宿主 exe 的父目录，不看 Steam 是否安装、哪个存档目录存在，也不能看薄壳所在目录。
// 两个版本可以共存；Win64 等其它布局仍按原规则找用户目录和工坊。
inline bool IsEpic() {
    static const bool epic = [] {
        std::wstring path(32768, L'\0');
        const DWORD n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (!n || n >= path.size()) return false;
        path.resize(n);
        const auto dir = std::filesystem::path(path).parent_path().filename();
        return _wcsicmp(dir.c_str(), L"Win64EOS") == 0;
    }();
    return epic;
}

inline const wchar_t* UserFolder() {
    return IsEpic() ? L"Sid Meier's Civilization VI (Epic)" : L"Sid Meier's Civilization VI";
}

// 插件启用集和主菜单的使用者列表必须读同一个库。找不到也不借另一版的启用集。
inline std::wstring ModsSqlitePath() {
    wchar_t* local = nullptr;
    if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local)) || !local) {
        return {};
    }
    const auto path = std::filesystem::path(local) / L"Firaxis Games" / UserFolder() / L"Mods.sqlite";
    CoTaskMemFree(local);
    return path.wstring();
}

}  // namespace GamePaths
