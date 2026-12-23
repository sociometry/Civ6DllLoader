#include "pch.h"

#include "MatchSplash.h"

#include <windows.h>

#include <atomic>
#include <thread>
#include "../common/ProtonCompat.h"

namespace MatchSplash {
namespace {

constexpr UINT kMsgQuit = WM_APP + 1;
constexpr wchar_t kClassName[] = L"Civ6DllLoaderMatchSplash";

std::thread g_thread;
std::atomic<bool> g_stop{false};
std::atomic<HWND> g_hwnd{nullptr};

constexpr wchar_t kText[] =
    L"检测到游戏版本更新，正在进行跨函数匹配，请勿关闭游戏。\n"
    L"匹配完成后游戏会自动关闭并写回缓存，请重新启动游戏。\n"
    L"\n"
    L"Detected a game update — matching functions across versions.\n"
    L"Please do not close the game.\n"
    L"When matching finishes the game will close by itself; start it again.";

void OnPaint(HWND h) {
    PAINTSTRUCT ps{};
    HDC dc = BeginPaint(h, &ps);
    if (dc) {
        RECT rc{};
        GetClientRect(h, &rc);

        static HFONT titleFont = CreateFontW(-22, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
            DEFAULT_PITCH | FF_DONTCARE, L"Microsoft YaHei");
        static HFONT bodyFont = CreateFontW(-17, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
            DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
            DEFAULT_PITCH | FF_DONTCARE, L"Microsoft YaHei");

        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, RGB(0x20, 0x20, 0x20));

        RECT body = rc;
        body.left += 24; body.right -= 24; body.top += 18; body.bottom -= 10;

        // 标题
        RECT title = body;
        title.bottom = title.top + 34;
        HGDIOBJ old = SelectObject(dc, titleFont);
        DrawTextW(dc, L"Civ6DllLoader 正在匹配符号", -1, &title,
            DT_LEFT | DT_SINGLELINE | DT_VCENTER);
        SelectObject(dc, old);

        // 正文（中英双语）
        RECT text = body;
        text.top = title.bottom + 6;
        old = SelectObject(dc, bodyFont);
        DrawTextW(dc, kText, -1, &text, DT_LEFT | DT_TOP | DT_WORDBREAK);
        SelectObject(dc, old);

        EndPaint(h, &ps);
    }
}

LRESULT CALLBACK WndProc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    switch (msg) {
    case WM_ERASEBKGND: {
        HDC dc = reinterpret_cast<HDC>(w);
        RECT rc{};
        GetClientRect(h, &rc);
        HBRUSH b = CreateSolidBrush(RGB(0xF7, 0xF7, 0xF9));
        FillRect(dc, &rc, b);
        DeleteObject(b);
        return 1;
    }
    case WM_PAINT:
        OnPaint(h);
        return 0;
    case WM_CLOSE:            // 不可关闭
        return 0;
    case WM_SYSCOMMAND:       // 吞掉 Alt+F4 / 系统菜单
        if ((w & 0xFFF0) == SC_CLOSE || (w & 0xFFF0) == SC_KEYMENU) return 0;
        break;
    case kMsgQuit:
        DestroyWindow(h);
        PostQuitMessage(0);
        return 0;
    case WM_DESTROY:
        g_hwnd.store(nullptr, std::memory_order_release);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(h, msg, w, l);
}

void ThreadMain() {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = kClassName;
    wc.hbrBackground = nullptr;   // 自绘
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassExW(&wc);        // 已注册则失败，无妨

    RECT wa{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0);
    const int W = 660;
    const int H = 258;
    const int x = wa.left + ((wa.right - wa.left) - W) / 2;
    const int y = wa.top + ((wa.bottom - wa.top) - H) / 2;

    if (g_stop.load(std::memory_order_acquire)) return;

    // 无 WS_SYSMENU -> 标题栏没有关闭按钮
    HWND hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
        kClassName, L"Civ6DllLoader",
        WS_POPUP | WS_CAPTION | WS_BORDER,
        x, y, W, H,
        nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) return;
    g_hwnd.store(hwnd, std::memory_order_release);

    if (g_stop.load(std::memory_order_acquire)) {
        DestroyWindow(hwnd);
        return;
    }

    ShowWindow(hwnd, SW_SHOWNOACTIVATE);   // 不抢焦点
    UpdateWindow(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

}  // namespace

void Show() {
    if (ProtonCompat::PopupsSuppressed()) return;
    if (g_thread.joinable()) return;   // 已在显示
    g_stop.store(false, std::memory_order_release);
    g_thread = std::thread(ThreadMain);
}

void Close() {
    if (!g_thread.joinable()) return;
    g_stop.store(true, std::memory_order_release);
    if (HWND h = g_hwnd.load(std::memory_order_acquire)) {
        PostMessageW(h, kMsgQuit, 0, 0);
    }
    g_thread.join();
}

}  // namespace MatchSplash
