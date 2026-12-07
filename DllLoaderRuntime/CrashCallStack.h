#pragma once
// CrashCallStack.h — 崩溃对话框 Call Stack 增强（根因与方案见 docs/crash-callstack-analysis.md）。
//
// 游戏崩溃路径从不初始化 dbghelp（LoadSymbols 是死代码），且 GetSymbolInfo 全有或全无，
// 导致对话框每行 "??? ! ??? ???, line 0"。本模块在 Loader 内挂两个 detour：
//   * Platform::DebugHelper::WalkStack —— 走栈前幂等初始化 dbghelp（补模块/unwind 信息，栈帧变干净）；
//   * 帧格式化回调（sub_1409865C0 / sub_140994320）—— 自行格式化每行：模块 ! 符号 [地址]，
//     sidecar 已知映像（exe/GameCore）显示 RVA（基址跨运行不稳定），其余模块显示绝对地址。
// 失败仅日志降级，不影响 Loader 其它功能。
namespace CrashCallStack {

// 尽早安装 VEH + raw crash log（Logger::Init 之后即可调用）。
void InstallExceptionLogger();

// 在 WorkerMain 的 LoaderHooks::InstallAll 之后调用；调用方不得持 Runtime::MinHookMutex()。
bool Init();

}  // namespace CrashCallStack
