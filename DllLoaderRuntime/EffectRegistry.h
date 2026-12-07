#pragma once

#include "../common/HookAPI.h"
// EffectRegistry — Loader 提供的「自定义 Effect 注册机制」。
//
// **只管机制，不管行为。** Loader 负责把插件写的三个回调接进引擎的
// EffectFactory 体系；effect 叫什么名字、消费哪些 SQL 参数、做什么事，
// 全部由插件决定。
//
// 为什么需要这层：
//   GameEffects::Registry<IModifierEffectFactory> 的 vector 只在 GameCore 静态
//   初始化阶段被写（每个 effect 一个 __Eautoreg*），运行期没有增删入口。
//   而且注册它需要一套逆向后才知道的布局：32 槽虚表、16 字节工厂对象、
//   16 字节 shared_ptr 控制块、RTTI COL、_aligned_malloc 配对……每个插件
//   各写一遍既重复又容易踩坑。
//
// Loader 代做的部分（插件不用管）：
//   * 解析 Registry<IModifierEffectFactory>::GetTypes（唯一的外部符号依赖）
//   * 自建 32 槽虚表：[-1] 借 donor 的 RTTI，[0]/[5]/[6] 填插件回调，
//     其余填 return_0 桩
//   * 写自己的 Create：_aligned_malloc(16 + objectSize)，填控制块，
//     调插件 Initialize
//   * 建 16 字节工厂对象 {vtable, typeHash}，实现 GetTypeId / GetTypeName
//   * 按 typeName 查重后 push 进注册表
//
// 插件必须自己实现的部分（三个都不可省略）：
//   Initialize — 解析 SQL 参数写进对象。params 是栈对象，调用返回后即失效，
//                必须当场抄走，Apply 阶段拿不到。
//   Apply      — 生效逻辑。引擎唯一直接调用的槽（vtable[5]）。
//   Remove     — 撤销逻辑。**会**被调用（RemoveEffect 里有两处调用点），
//                改状态的 effect 必须在这里做逆运算。
//
// 可选：
//   Destroy    — 析构对象内部持有的资源。shared_ptr 强引用归零时调用（= C++ 析构），
//                此时对象字段仍完整。**只管对象内部**，内存由 Loader 在弱引用归零时
//                _aligned_free。对象是 POD 就传 nullptr。
//                与 C++ 语义一致：Initialize 返回 false 时不调（构造失败不跑析构）。
//                引擎那套 _Ref_count_base 的 [0]/[1] 分工我们逐条照搬：
//                [0] 只析构、[1] 只还内存，不会重复析构。
//
// 生命周期：GameCore 映像随换局重建，注册表也跟着消失。Loader 在阶段 B
// （插件加载之前）重新注册一次，ResetForReload 只复位本模块缓存。
namespace EffectRegistry {

// 一个自定义 effect 的描述。所有字段在 Register 返回后都不再被引用，
// 字符串可以是插件模块内的静态字面量（Loader 会拷贝一份）。
// ModifierEffectDesc 定义在 common/HookAPI.h（ABI 的一部分，插件侧同款头文件）。
// 这里不重复定义 —— 两处各写一份必然漂移，编译期就会因为类型不同而拒绝。

// 注册一个自定义 effect。
// 返回 true = 已注册（或早已注册过）。false = 失败，具体原因见日志。
//
// 只能在 GameCore 映像已 attach、且对局逻辑开始之前调用 —— 通常直接在
// 插件的 OnLoad 里调即可。
//
// 失败不会留下半个注册：要么完整注册，要么什么都不做。
bool Register(const ModifierEffectDesc* desc);

// 按名字查这个 effect 是否已被本模块注册（诊断用）。
bool IsTypeRegistered(const char* typeName);

// 换局/退对局：GameCore 映像即将重建，清掉本模块缓存的地址。
// 注册表本身随映像一起消失，这里只复位自己的状态。
void ResetForReload();

}  // namespace EffectRegistry