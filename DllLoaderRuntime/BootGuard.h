#pragma once
// BootGuard — 启动期崩溃检测。
//
// 监控窗口：从 loader 启动，到【主菜单 UI 注入成功、用户能看到 loader 设置面板】为止。
// 为什么是这个窗口：主界面进不去，用户就没法在游戏里关插件；只能由本机制替他兜底。
// 窗口关闭（MarkReady）之后的一切崩溃都不再计数 —— 那多半是显卡/内存/游戏本体，
// 算到插件头上只会让用户白关功能。
//
// 判定：
//   上次启动没走到 MarkReady 就没了  -> crashStreak + 1
//   上次启动走到了 MarkReady          -> crashStreak = 0
//   连续 2 次  -> 弹窗，提议禁用 Global 插件（ENABLE_GLOBAL=false）
//   连续 3 次  -> 弹窗，提议卸载 loader（改名成 winmm_Old.dll）
//
// 状态文件：<exe目录>\Civ6DllLoader\boot_<exe名>.state
//   DX11/DX12 分开计：两个 exe 共用一个文件会互相把对方的连续计数打断。
//   纯文本，用户能看懂、能手动删；出问题时删掉它就等于重置。

namespace BootGuard {

// 启动最早期调用（WorkerMain 一开始）。读上次状态、更新连续计数、必要时弹窗处置，
// 然后写入本次的"启动中"标记。必须在加载任何插件之前完成。
void Begin();

// Logger 就绪后调用，把 Begin 期间攒下的结论落到日志（Begin 早于 Logger::Init）。
void Report();

// 主菜单 UI 注入成功、用户能看到 loader 设置面板时调用：关闭监控窗口并清零。
void MarkReady();

}  // namespace BootGuard