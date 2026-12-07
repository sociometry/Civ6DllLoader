#pragma once

#include "../common/HookAPI.h"

#include <Windows.h>
#include <cstddef>
#include <cstdint>

// 磁盘映像（pristine image）视图：把模块【文件里】的段字节读进来，供 AOB 扫描使用。
//
// 为什么需要它：MinHook 会把被 hook 的函数入口改写成 5 字节 jmp，之后再拿内存扫
// 那些"包含函数入口"的 AOB 就必然落空。文件里的字节永远不会被改写，所以只要映像
// 身份对得上，扫文件就等于扫"打补丁之前"。
//
// 三条不变式（Map 时校验，任一不满足就整体判为不可用并回退到内存扫描）：
//   1) 文件的 TimeDateStamp + SizeOfImage + 段数 与已加载映像一致（同一份二进制）；
//   2) 段的 VirtualAddress / SizeOfRawData / PointerToRawData 与已加载映像的头一致；
//   3) 第一次使用某段时把它与内存逐字节比对，必须完全相同（挡住运行期被外部改写、
//      磁盘文件被 Steam 换掉、以及 .text 里真有重定位的那类映像）。
//
// 第 3 条是"无损"的硬保证：文件视图只在【与内存完全相同】时才参与扫描，因此用它
// 扫描的结果与扫内存逐字节等价。
namespace PristineImage {

// 按段 RVA 取磁盘视图，只保证前 needBytes 字节可用（= 内存扫描实际会读到的范围）。
// 成功时 outSize >= needBytes，且这 needBytes 字节与内存逐字节相同。
// 失败返回 false，调用方回退内存扫描；失败只记一次日志。
bool GetSectionByRva(HookImageId image, uintptr_t sectionRva, size_t needBytes,
                     const uint8_t** outBytes, size_t* outSize);

// 丢弃该映像的缓存视图（image == kHookImageInvalid 时清全部）。
// GameCore 重载时必须调，否则会拿旧 DLL 的字节去扫新 DLL。
void Reset(HookImageId image);

}  // namespace PristineImage
