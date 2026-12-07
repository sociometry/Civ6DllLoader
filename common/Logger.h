#pragma once
#include <string>

namespace Logger {
    // 日志仅记录诊断信息；进程级异常处理器和崩溃上报由宿主管理。
    void Init(const wchar_t* logFileName = L"civ6_mod_log.txt", bool alsoOutputDebug = true);
    void Shutdown();

    // 普通信息行。行首只有时间戳，不加级别前缀。
    void Log(const char* format, ...);
    // 前缀 "[WARN] "：功能降级、被跳过、可继续的运行期异常。
    void Warn(const char* format, ...);
    // 前缀 "[ERROR] "：定位失败、安装失败、被拒、崩溃捕获等需要排查的失败。
    // 统一前缀是给排查用的：grep 一下就能一次捞全部失败行，不必逐个认消息措辞。
    void Error(const char* format, ...);
}
