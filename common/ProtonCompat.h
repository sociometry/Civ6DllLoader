#pragma once
#include <windows.h>
#include <string>

namespace ProtonCompat {

inline const char* WineVersion() {
    static const char* cached = []() -> const char* {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) return nullptr;
        using WineGetVersionFn = const char* (__cdecl*)();
        auto fn = reinterpret_cast<WineGetVersionFn>(GetProcAddress(ntdll, "wine_get_version"));
        return fn ? fn() : nullptr;
    }();
    return cached;
}

inline bool IsWine() {
    return WineVersion() != nullptr;
}

inline bool PopupsSuppressed() {
    wchar_t buf[16]{};
    const DWORD n = GetEnvironmentVariableW(L"CIV6_NO_POPUPS", buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
    return n > 0 && (buf[0] == L'1' || buf[0] == L't' || buf[0] == L'T' || buf[0] == L'y' || buf[0] == L'Y');
}

// Under Wine/Proton (especially fullscreen Wayland/Gamescope), modal Win32 MessageBoxW dialogs
// launched before the game window exists frequently hang invisible behind the compositor.
inline bool SuppressModalPopups() {
    return IsWine() || PopupsSuppressed();
}

inline bool EnvFlagEnabled(const wchar_t* name) {
    wchar_t buf[16]{};
    const DWORD n = GetEnvironmentVariableW(name, buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
    return n > 0 && (buf[0] == L'1' || buf[0] == L't' || buf[0] == L'T' || buf[0] == L'y' || buf[0] == L'Y');
}

// Convert a POSIX path (e.g. "/home/user/.local/share/Steam" from Linux libraryfolders.vdf
// or STEAM_COMPAT_CLIENT_INSTALL_PATH) into a Wine DOS path (e.g. "Z:\\home\\user\\...").
// Leaves existing Windows drive/UNC paths untouched.
inline std::wstring LinuxPathToWinePath(const std::wstring& path) {
    if (path.empty() || path[0] != L'/') return path;
    // Do not touch "//server/share" style UNC paths.
    if (path.size() >= 2 && path[1] == L'/') return path;

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (k32) {
        using WineGetDosFileNameFn = WCHAR* (__cdecl*)(LPCSTR);
        auto fn = reinterpret_cast<WineGetDosFileNameFn>(GetProcAddress(k32, "wine_get_dos_file_name"));
        if (fn) {
            const int n = WideCharToMultiByte(CP_UTF8, 0, path.c_str(), -1, nullptr, 0, nullptr, nullptr);
            if (n > 0) {
                std::string utf8(static_cast<size_t>(n), '\0');
                if (WideCharToMultiByte(CP_UTF8, 0, path.c_str(), -1, utf8.data(), n, nullptr, nullptr) == n) {
                    WCHAR* dos = fn(utf8.c_str());
                    if (dos) {
                        std::wstring out(dos);
                        HeapFree(GetProcessHeap(), 0, dos);
                        if (!out.empty()) return out;
                    }
                }
            }
        }
    }

    std::wstring out = L"Z:";
    out.reserve(path.size() + 2);
    for (wchar_t ch : path) {
        out.push_back(ch == L'/' ? L'\\' : ch);
    }
    return out;
}

// Proton sets STEAM_COMPAT_CLIENT_INSTALL_PATH to the host Linux Steam root directory.
inline std::wstring GetSteamCompatClientInstallPath() {
    wchar_t buf[4096]{};
    const DWORD n = GetEnvironmentVariableW(L"STEAM_COMPAT_CLIENT_INSTALL_PATH", buf,
        static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])));
    if (n == 0 || n >= sizeof(buf) / sizeof(buf[0])) return {};
    return LinuxPathToWinePath(std::wstring(buf, n));
}

}  // namespace ProtonCompat
