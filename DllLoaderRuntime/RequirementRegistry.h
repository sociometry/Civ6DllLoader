#pragma once

#include "../common/HookAPI.h"

// RequirementRegistry — Loader 提供的「自定义 Requirement 注册机制」。
//
// **只管机制，不管行为。** 插件给「类型名 + 两个回调」，Loader 负责把工厂塞进
// GameEffects::Registry<IRequirementFactory>，并让每个实例挂着正确的虚表活下来。
//
// 为什么需要这层：
//   · Registry<IRequirementFactory> 的 vector 只在 GameCore 静态初始化阶段被写，
//     运行期没有增删入口；要插进去得知道 vector 的访问器、工厂对象大小、
//     仓库的容量检查规则。
//   · 每个实例都是 std::shared_ptr 管理，控制块布局（+0x08 强引用 / +0x0C 弱引用）
//     与释放时机要从 _Ref_count_base 的反汇编里抄；借引擎的 _Ref_count_obj_alloc<T>
//     虚表又因为 T 不是自己的类型而会析构错对象。
//   · 实例虚表有 23 槽，全部由 Loader 自建；只有 [21] OnInitialize / [22] Test
//     该由具体 requirement 实现。
//
// Loader 代做的部分（插件不用管）：
//   * 解析 4 条结构性下限符号：SimpleRequirement 的 ctor / Initialize / 析构、
//     Registry<IFactory>::GetTypes。**其余一律自写** —— _Do_enable、基类虚表、
//     ArgumentProcessor 三件套（vftable / GetStringValue / shared_ptr::operator=）
//     全部移除，见 docs/DESIGN_RequirementVtable.md
//   * 建实例虚表：[0]~[20] 逐槽自写（偏移读写，含 4 个无调用点的死槽
//     [3] SetInstanceId / [11] Activate / [12] Deactivate / [20] ReturnZero），
//     只把 [21] / [22] 指向插件回调
//   * 自建控制块：16 字节头 + 2 槽虚表；并在头与对象之间留一格放条目指针
//   * 工厂虚表实为 6 个有效槽（[0] 删析构 / [1] GetTypeName / [2] return_0 /
//     [3] Create / [4] ExtendArguments / [5] ValidateDefinition）；实现铺满 7 格作防御，
//     未实现的槽填 return_0 桩，**绝不留 null**：DatabaseWriter 会调 [2]
//   * Create：分配 → 控制块 → 基类 ctor → 换自建实例虚表 → 自写 _Do_enable → Initialize
//   * 读 SQL 参数的小工具 GetArgumentString（直接自解析定义的参数 vector，
//     不构造 ArgumentProcessor、不复制 shared_ptr、不泄漏引擎 string）
//
// 插件必须自己实现：
//   Initialize — 解析 SQL 参数写进 +0xA8 起的私有区。params 只在本次调用有效。
//   Evaluate   — 返回 0 = Met / 1 = NotMet（2/3 反向编码，4 = Triggered）。
// 可选：
//   Destroy    — 清自己持有的资源（等价 C++ 析构）。内存归 Loader，别在里面释放 self。
//
// 生命周期：GameCore 映像随换局重建，注册表也跟着消失；Loader 在阶段 B 重新注册一次。
namespace RequirementRegistry {

// 注册一个自定义 requirement。返回 true = 已注册（或早已注册过）。
// 只能在 OnLoad 里调：RequirementLibrary 构造时对注册表拍哈希快照，之后进去的工厂查不到。
bool Register(const RequirementDesc* desc);


// 诊断：这个类型名是否已注册。
bool IsTypeRegistered(const char* typeName);

// 换局/退对局：清掉本模块缓存的地址与条目表（不释放引擎仍可能持有的工厂对象）。
void ResetForReload();

}  // namespace RequirementRegistry
