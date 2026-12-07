#pragma once

#include "../common/HookAPI.h"

#include <Windows.h>
#include <cstddef>
#include <cstdint>

// 进程内可寻址 PE 映像的统一注册与 RVA 换算。
//
// exe 在首次查询时自动识别；GameCore 由生命周期代码在 attach/detach 时登记。
// 这里不保存任何 RVA 或符号，调用方仍负责按具体 HookImageId 选择偏移。
namespace ImageAddress {

HookImageId IdentifyExecutable();
HookImageId IdentifyGameCore(HMODULE module);

// 成功 attach 后 LoadedGameCore() 返回该映像；失败不会改变当前登记。
bool AttachGameCore(HMODULE module);
void DetachGameCore();

HookImageId LoadedGameCore();

bool IsLoaded(HookImageId image);
bool GetInfo(HookImageId image, HookImageInfo* outInfo);
// span 参数已移除：它原本只用于「写内存前确认剩余空间够」的范围校验，
// 而真正写内存的 Patch 路径已有 IsRangeOpenToCaller 做整段校验，这里重复且
// 容易误用（传 0 会被判非法，但 0 恰恰是「我只要地址」最自然的写法）。
void* ResolveByRva(HookImageId image, uintptr_t rva);

bool Contains(HookImageId image, const void* address);

}  // namespace ImageAddress
