#pragma once

// ---------------------------------------------------------------------------
// 本文件有两份拷贝，必须保持字节一致：
//   Civ6DllLoader/common/HookAPI.h     （loader 侧，编译进 runtime）
//   Civ6DllMods/include/HookAPI.h      （插件侧，三个 recipe 共用）
// 改一处必须同步另一处。两边路径不共享是有意的：两个仓库要能各自签出编译。
// ---------------------------------------------------------------------------

#include <Windows.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

// Plugin <-> Runtime HookAPI ABI.
//
// 【预发布阶段：没有任何存量插件需要兼容】删改这个表不升版本号——从未对外发布过插件，
// 1 是 apiVersion 唯一出现过的值。首次对外发布之后若再破坏前缀，才需要递增版本号，
// 并把配套的兼容约定补回来。
//
// 拒载插件 ≠ "它的代码没跑过"：LoadLibraryExW 已经执行过插件的 DllMain 与 CRT 初始化，
// 所以被拒的模块可能已经持有线程或裸 OS 级钩子。这是一个信任边界，不是安全保证。
// 文件尾部的类别门禁让 GameCore 专属入口在 Global 插件里编译期就报错。
/* Loader 侧（非插件 TU）：DllLoaderRuntime 在 vcxproj 预处理宏里【显式】定义
   CIV6_HOOKAPI_BUILD_IMPL。没有它，Loader 那些包含 HookAPI.h 的 TU 会命中文件尾部的
   "必须声明插件类别" #error；插件工程不得定义它。（薄壳 DllLoader 不包含本头，也就不
   再定义该宏。） */

// 插件类别取值（1=Global，2=GameCore；3 预留给未来的 Frontend）。
// 这里先按插件宏定值：紧随其后的 Civ6PluginKind 导出要用它；文件尾部的门禁块再用 #ifndef
// 兜底定义同样的值（那里拿它重命名 GameCore 专属成员，让越界调用在编译期报错）。
// Loader 侧（CIV6_HOOKAPI_BUILD_IMPL）不定义该值。
#if defined(CIV6_PLUGIN_GLOBAL)
#define CIV6_PLUGIN_KIND_VALUE 1u
#elif defined(CIV6_PLUGIN_GAMECORE)
#define CIV6_PLUGIN_KIND_VALUE 2u
#endif


// 预发布阶段（从未对外发布过任何插件）：删改前缀不升版本号，1 是唯一出现过的值。
// 首次对外发布之后再破坏前缀，才按规则 3 递增。
#ifndef CIV6_HOOK_API_VERSION
#define CIV6_HOOK_API_VERSION 1u
#endif

// 插件类别导出（由本头文件自动发出，插件作者零改动）：
//   loader 在调 OnLoad 之前 GetProcAddress("Civ6PluginKind") 读它，用低 32 位 kind 与"安装路径
//   推出的类别"对账，不符 = OnLoad 之前就拒载（此刻插件没有任何钩子/补丁/回调，FreeLibrary 永远安全）。
//   高 32 位 apiVersion 只进日志/诊断，不参与拒载：ABI 兼容性仍由插件侧 HookContext_IsCompatible 判。
//   inline 是必须的（同一头文件被多个 TU 包含）；返回值是纯常量，不碰游戏状态、不需要 static。
//   loader 侧（CIV6_HOOKAPI_BUILD_IMPL）不发出该导出。
#if defined(CIV6_PLUGIN_GLOBAL) || defined(CIV6_PLUGIN_GAMECORE)
#if !defined(CIV6_PLUGIN_KIND_VALUE)
#error "CIV6: 必须声明插件类别（CIV6_PLUGIN_KIND_VALUE = 1 Global / 2 GameCore）"
#endif
extern "C" __declspec(dllexport) inline uint64_t Civ6PluginKind(void) {
    return static_cast<uint64_t>(CIV6_PLUGIN_KIND_VALUE) |
        (static_cast<uint64_t>(CIV6_HOOK_API_VERSION) << 32);   // 低 32=kind，高 32=apiVersion
}
#endif

// Opaque Localization::String storage size for stack buffers (bytes). Prefer LocCreate/LocDestroy.
#ifndef CIV6_HOOK_API_LOC_STRING_BYTES
#define CIV6_HOOK_API_LOC_STRING_BYTES 256u
#endif

#ifdef __cplusplus

extern "C" {
#endif

typedef int(__fastcall* LuaMethodFunc)(void* L);

typedef struct LuaMethodInfo {
    LuaMethodFunc luaMethodFunc;
    const char* internalName;
    const char* exposedName;
} LuaMethodInfo;

typedef void (*MessageHandlerFn)(const char* topic, const void* data, size_t len);

// Lua 侧参数打包回调（RegisterGameEvent 用）：插件往 Lua 栈压**任意个任意类型**的参数，
// 返回压入个数（0 = 无参调用）。用法与 Lua C 函数一致：
//   标量：LuaPushInteger/… 逐个压，return 5 → Call(42, "smoke", 1.5, true, nil)
//   表：  LuaCreateTable + LuaSetField 填字段，return 1 → Call(info)（字符串键/嵌套/数组）
//   混合：随意组合。
// runtime 负责其余全部机制：活跃 state 获取、锁协议、GameEvents[name].Call、栈清理。
// 仅游戏线程调用；L 为当前活跃游戏 Lua 状态。
typedef int (*GameEventPushFn)(void* L, const void* payload);
typedef void (*ScriptGlobalsFn)(void* L);

// 可被插件寻址的具体 PE 映像。同一时刻一个 exe 与一个 GameCore 可以共存。
typedef enum HookImageId {
    kHookImageInvalid = 0,
    kHookImageExeDx11,
    kHookImageExeDx12,
    kHookImageGameCoreBase,
    kHookImageGameCoreXP1,
    kHookImageGameCoreXP2
} HookImageId;

// 段限定：ResolveByRvaEx / ResolveByPattern 用。kSectionImage = 整个镜像（镜像相对 RVA）。
typedef enum HookImageSection {
    kSectionImage = 0,   // 默认：整个镜像（不按段切）
    kSectionText,        // .text
    kSectionIdata,       // .idata
    kSectionRdata,       // .rdata
    kSectionData         // .data
} HookImageSection;

typedef struct HookImageInfo {
    uint32_t structSize;  // 调用前设为 sizeof(HookImageInfo)；0 视为当前头文件大小
    HookImageId image;
    uintptr_t base;
    size_t imageSize;
} HookImageInfo;

// ---- 通用取址描述（不限映像；exe 域配 HookInfoExe 二选一）----
// 三种取址方式，全部经 SymbolMatch 矫正。没有 AOB 兜底 —— 定位与消歧都已内化到
// 匹配阶段（容器里带函数体指纹 / call 序号 / 引用字符串）：
//   kHookInfoRva    : rva（走 pdata 矫正，语义同 ResolveByRva）
//   kHookInfoVTable : vtableName + 槽序号（0,1,2...，同 ResolveByVTable）
//   kHookInfoName   : 符号名（demangled / mangled 均可，同 ResolveByName）
typedef enum HookInfoKind {
    kHookInfoRva = 0,
    kHookInfoVTable = 1,
    kHookInfoName = 2
} HookInfoKind;

typedef struct HookInfoVTableRef {
    const char* vtableName;
    uint32_t slotIndex;   // 槽函数序号（0 起；不是字节偏移）
} HookInfoVTableRef;

typedef struct HookInfo {
    HookInfoKind kind;
    // 只描述「怎么找到它」：RVA / vtable 槽 / 符号名。
    // AOB、vice 约束、期望字符串都不在这里 —— 那三样已经内化到 SymbolMatch 的匹配阶段
    // （容器里有函数体指纹、call 序号、引用字符串），运行时由 CorrectRva 统一矫正并确认。
    union {
        uintptr_t         rva;
        HookInfoVTableRef vtable;
        const char*       name;
    } u;
} HookInfo;

// 按当前进程实际加载的 exe 二选一：CivilizationVI.exe -> dx11，CivilizationVI_DX12.exe -> dx12。
typedef struct HookInfoExe {
    HookInfo dx11;
    HookInfo dx12;
} HookInfoExe;

// Matches hks::LUA_GLOBAL - plugins can use this with LuaSetField.
enum { kHookApiLuaGlobal = -10002 };

// LuaCPcall: negative values are loader errors (Lua stack unchanged).
// Zero is success; positive values are the engine's Lua error status.
enum {
    kHookApiLuaCallUnavailable = -1,
    kHookApiLuaCallInvalidArgument = -2
};

// PushLuaMethods sigType：目标 PushMethods 函数的第一个参数形态。
//   NoManager   = PushMethods(lua_State* L, int stackOffset)
//   WithManager = PushMethods(void* manager, lua_State* L, int stackOffset)
enum {
    kHookApiPushNoManager = 0,
    kHookApiPushWithManager = 1
};

typedef enum HookApiPushMethodsResult {
    kHookApiPushMethodsFailed = 0,
    kHookApiPushMethodsInstalled = 1
} HookApiPushMethodsResult;

// GetSymbolDbState 的返回值：内置符号库（sidecar）与目标映像的匹配状态。
// 用途：插件在依赖硬编码旧 RVA / 符号名之前，先判断矫正机制是否可用，
// 从而决定"照常用"还是"降级/关闭功能并提示用户更新 Loader"。
typedef enum HookApiSymbolDbState {
    // sidecar 里没有该映像的模块：完全没有符号数据，ResolveByRva/ResolveByName 必然失败。
    kHookApiDbNoContext = 0,
    // 有该映像的模块，但尚未建表（映像还没加载，或建表还没轮到）。稍后再查。
    kHookApiDbNotReady,
    // 建表失败：本次会话该映像不做矫正，旧 RVA 会解析失败（fail-closed，不回退原 RVA）。
    kHookApiDbBuildFailed,
    // 符号库与该映像**同一构建**：RVA 恒等，最可靠。此时 GetSymbolDbMatchRatio 返回 1.0。
    kHookApiDbIdentical,
    // 跨版本对齐成功：旧 RVA 会被矫正到当前映像。个别函数可能未匹配上，
    // 用 GetSymbolDbMatchRatio 看整体比例；单点是否可用仍以解析结果为准。
    kHookApiDbCrossVersion
} HookApiSymbolDbState;

// ---------------- 插件 ABI 引导结构（唯一永久冻结的部分） ----------------
// loader 在 OnLoad 时把它传进来。这是 ABI 里唯一冻结的东西：
// 入口可以按名字增删，这里永远不动。插件的表由 HookAPI_Resolve 据此填满。
//
// 【字段顺序是刻意的】structSize 放偏移 0，它兼作"部署是否一致"的哨兵：
// 若插件与 loader 不是同一次构建（改了头文件却只重编了一边），两边对偏移的解释就不同，
// 此时新插件会把陈旧表的 apiVersion(=1) 读成 structSize，1 < sizeof(HookContext) 直接判否。
// 反过来旧插件把新表的 structSize(=16) 读成 apiVersion，不等于 1，同样判否。
// 两个方向都在调用任何函数指针之前退出，不会出现"把 InstallHook 当 Query 调用"。
typedef struct HookContext {
    uint32_t structSize;   // offset 0：loader 侧 sizeof(HookContext)；兼作部署一致性哨兵
    uint32_t apiVersion;   // 恒为 1；预发布阶段删改入口不递增
    // 名字 -> 函数地址；未知名字返回 nullptr。只认下面清单里的入口名，
    // 不暴露 loader 的任何其它函数（这是一道白名单）。
    void* (*Query)(const char* name);
} HookContext;

// ---------------- 入口清单（唯一来源） ----------------
// 每行四列，列名与下面各处 X 宏的参数名一致：
//
//   X(entryName, returnType, params, category)
//
//   entryName   入口名（如 InstallHook）。它同时是结构体成员名、Query 的查找键
//               （经 #entryName 字符串化得到），所以改名等于删一个入口。
//   returnType  返回类型。生成结构体时用；解析时不需要（decltype 能推出来）。
//   params      参数表，【含外层括号】（如 (int playerId)）。整块作为一个宏实参，
//               因此里面的逗号不会被切碎。
//   category    kCommon   = Global 与 GameCore 两类插件都可用；
//               kGameCore = 仅 CIV6_PLUGIN_GAMECORE 生成成员，Global 编译期不可见；
//               kGlobal   = 仅 CIV6_PLUGIN_GLOBAL 生成成员，GameCore 编译期不可见。
//
// 【顺序即布局】loader 的 g_hookApi 用位置初始化，本清单顺序必须与它一致；
// 追加入口只可在末尾追加（docs/ARCHITECTURE.md §10.2）。
// 【槽位】：引擎只硬依赖 effect 虚表的三个槽，其余留空即可。
//   [0] Initialize (EffectParameters const&)                 —— 工厂 Create 内部
//   [5] Apply (shared_ptr<IModifierObject> const&, int run)  —— DynamicModifier::ApplyEffect
//   [6] Remove(shared_ptr<IModifierObject> const&, int run)  —— DynamicModifier::RemoveEffect
//
// 插件直接坐在 [5]/[6] 上（**不是**原版的槽 12/13）。原版里"把 shared_ptr 转成实体"
// 这件事分两套写法：A 类（UnitEffect 等 11 族）在 [5] 里 QI 后尾调用 [12]，
// 尾调用只传 (this, entity)，run 在转发中丢失；B 类（例：AdjustImprovementProperty）
// 把同样的转换内联在自己的 [5] 里做完。**转换本身每个 effect 都要做，区别只在写在哪。**
// 站在 [5] 上对所有族一致，run 也不会再丢。
//
// 【转换由 Loader 做】：插件在 subjects[] 里声明要哪些接口，Loader 在进 Apply 之前
// 逐个 QI 好，把结果按原顺序放进 ModifierSubjects。插件侧不出现 QueryInterface /
// -8 偏移 / 哨兵值判断。原版每个 effect 只硬编码一个 GUID（它们的 effect 通常只对
// 一种对象有效），这里换成数组。
//
// 常见接口 GUID 直接用 Civ6SDK/Common/Guid.h 的 Guids::kPlotInterface 等常量。
// 这些 UUID 不在 symdb 里，存引擎 .rdata 的绝对地址换版本就会指错地方。
//
// 为什么是数组：同一个壳可能同时响应多个 GUID。Objects::Improvement 的构造
// （RVA 0x68CF40）挂了六个子对象 ——
//   +0x0F0 ICity / +0x100 IImprovement / +0x110 IPlot
//   +0x120 IPlayer / +0x130 ITeam / +0x140 IGame
// 而挂在 TraitModifiers 上的同一个 Modifier，subject 是 Objects::Player，
// 只响应其中三个。插件靠 values[i].ok 分辨自己这次挂在什么上。
typedef struct ModifierEffectSubject {
    // 16 字节接口 UUID。指向插件模块里的常量（不要存引擎 .rdata 的地址，
    // 那些不在 symdb 里，换版本就指错地方）。
    // 常见值见下方注释里的 GUID 表，或直接用 Civ6SDK/Common/Guid.h 的常量。
    const void* guid;
} ModifierEffectSubject;

// 单个 QI 结果。
//
// values[i] 与 desc.subjects[i] 一一对应，所以【不需要】再带一份 guid ——
// 插件自己知道第 i 项声明的是哪个接口，直接用下标判断即可。
typedef struct ModifierSubjectValue {
    // QI 命中的接口子对象基址（= QueryInterface 返回值 - 8）；未命中为 nullptr。
    //
    // ⚠ 调用接口方法时 this 必须是【这个值】，不是壳基址。
    //   反汇编：Objects::Improvement::GetPlot 读 [rcx+0x40]，子对象在壳 +0x110，
    //   真实字段才在 +0x150。传壳基址会读到无关内存。
    void* iface;
} ModifierSubjectValue;

// 传给 Apply / Remove 的 subject 集合。
// values[i] 与 desc.subjects[i] 一一对应，count == desc.subjectCount。
// values[i].iface == nullptr 表示该接口 QI 失败（这次没挂在这种对象上）。
#define HOOK_MAX_SUBJECTS 8
typedef struct ModifierSubjects {
    uint32_t             count;
    uint32_t             _reserved;
    ModifierSubjectValue values[HOOK_MAX_SUBJECTS];
} ModifierSubjects;

typedef struct ModifierEffectDesc {
    // sizeof(ModifierEffectDesc)。Loader 据此判断 ABI 版本，
    // 将来追加字段时传小值的旧插件仍可用。
    uint32_t structSize;

    // SQL 里 KIND_EFFECT 的类型名，例如 "EFFECT_MY_THING"。最长 95 字节。
    const char* typeName;

    // 每个实例的字节数（不含 shared_ptr 控制块，Loader 自己加 16）。
    // 前 8 字节被 Loader 写成 vtable 指针，插件的数据从 +0x08 开始。
    // 传 0 表示无状态，Loader 仍会分配 8 字节放 vtable。
    uint32_t objectSize;

    // ---- subject：要 Loader 转换哪些接口 ----
    //
    // 数组 + 个数（而不是变长指针）：固定 8 项 = 128 字节，本结构一次注册有效，
    // 不值得为省这点空间引入生命周期问题。
    //
    // 填 0 个（subjectCount = 0）仍然合法：Apply 收到的 count 为 0。
    // 传超过 8 个会被拒绝注册。
    uint32_t               subjectCount;
    uint32_t               _reserved;
    ModifierEffectSubject  subjects[HOOK_MAX_SUBJECTS];

    // self     : Loader 分配的对象基址（+0x00 是 vtable，不要覆盖）
    // params   : EffectParameters*，**只在 Initialize 期间有效**
    // subjects : 已转换好的接口集合，与 desc.subjects[] 逐项对应。
    //            内容是引擎栈上的临时值，**只在本次调用期间有效**，
    //            不要保存 iface 指针（ObjectPool 回收后会悬垂）。
    // run      : DynamicModifier+0xE8 的运行计数器（不是回合号）
    bool (*Initialize)(void* self, const void* params);
    bool (*Apply)(void* self, const ModifierSubjects* subjects, int run);
    bool (*Remove)(void* self, const ModifierSubjects* subjects, int run);

    // 【可选】析构对象内部持有的资源。引擎的 shared_ptr 引用计数归零时，
    // Loader 的强引用钩子会调到这里 —— 语义等价于 C++ 析构函数。
    // 传 nullptr 表示对象的生命周期内不需要清理（只含 int / 枚举 / 定长数组）。
    //
    // 什么时候必须实现：
    //   · 对象体内有 std::string / std::vector / std::map / shared_ptr 等有析构的成员
    //   · 持有自己 new 出来的内存、系统句柄（HANDLE / FILE*）、锁、COM 引用
    //   · 需要反注册的东西（消息订阅、事件监听器）
    //
    // 契约：
    //   · self 是 Loader 分配的对象基址，**不要在这里 free(self) / delete self** ——
    //     内存由 Loader 在弱引用归零时统一 _aligned_free。
    //   · 只做"析构"。与 C++ 语义一致：**Initialize 返回 false 时不调用** ——
    //     构造失败时析构函数不跑，清理由 Initialize 自己负责。
    //   · 调用时机：引擎 shared_ptr 强引用归零（与 C++ 析构函数同义）。
    //     此时对象已不再被任何 modifier 引用。
    //   · 本回调是**插件的代码**。插件一定比 GameCore 后卸载，所以只要在
    //     OnUnload 之前不主动卸载就不会悬垂；Loader 不做额外保护。
    void (*Destroy)(void* self);
} ModifierEffectDesc;

// ---- 自定义 Requirement（机制层注册）----
//
// 与 ModifierEffectDesc 对称：插件只给「类型名 + 两个回调」，引擎侧那一套
// （工厂对象、工厂虚表、实例虚表、shared_ptr 控制块）全由 Loader 代做。
//
// Loader 代做的部分（每个自定义 requirement 都一样，没必要让插件各写一遍）：
//   · 工厂对象 + 6 个有效槽的工厂虚表：[1] GetTypeName / [3] Create / [5] ValidateDefinition，
//     其余槽全部填 return_0 桩 —— **一个槽都不能留 null**：
//     DatabaseWriter::WriteRequirementData 会 call 工厂虚表的 [2]（实测 0xC0000005）。
//     实现铺满 7 格作防御；所谓"第 7 槽"其实是相邻 EffectFactory 表的 [0]。
//   · 实例虚表：**[0]~[20] 由 Loader 逐槽自写**（纯偏移读写，不依赖原版函数），
//     只把 [21] Initialize / [22] Test 指到插件的回调。含 4 个本构建无调用点的死槽
//     [3] SetInstanceId / [11] Activate / [12] Deactivate / [20] ReturnZero —— 照样实现。
//   · shared_ptr 控制块：16 字节头 + 2 槽自建虚表（_Destroy / _Delete_this），
//     并在控制块与对象之间留一格放 Loader 自己的条目指针（插件看不到）。
//   · 分配：等价引擎 operator_new 的 _aligned_malloc((n + 15) & ~15, 16)。
//
// 原生符号依赖只剩 4 条（结构性下限）：SimpleRequirement 的 ctor / Initialize /
// 析构，以及 Registry<IRequirementFactory>::GetTypes。_Do_enable、基类虚表、
// ArgumentProcessor 那几条都已自写替代。
//
// 插件私有数据从实例的 +0xA8 开始（sizeof(SimpleRequirement) 就是 0xA8，
// 具体类的自有数据也都从这之后开始），长度由 objectSize 声明，初始为全 0。
typedef struct RequirementDesc {
    // sizeof(RequirementDesc)，兼作 ABI 哨兵。
    uint32_t structSize;

    // SQL 里 Requirements.RequirementType 的名字，例如 "REQUIREMENT_MY_THING"。最长 95 字节。
    // ValidateDefinition 会拿它和定义里 TypeId 的哈希对账，对不上就不实例化。
    const char* typeName;

    // 插件私有数据字节数（0 = 只用基类）。数据在实例 +0xA8 处，Create 时已清零。
    uint32_t objectSize;
    uint32_t _reserved;

    // 槽 [21]。self = 实例；params = RequirementParameters*，**只在本次调用期间有效**。
    // 返回 false = 定义无效，引擎会把这次 Create 记为失败，对象随即销毁。
    // 这是**第一次 Evaluate 之前**唯一的初始化机会（Initialize 里紧接着就会 Test）。
    bool (*Initialize)(void* self, const void* params);

    // 槽 [22]。返回 RequirementState：0 = Met、1 = NotMet（2/3 是反向编码，
    // 4 = Triggered 脉冲）。插件的 def 没开 IsInverse 时按 0 = Met 直写即可，
    // 取反由引擎在 SetState 里按 def 的 IsInverse 再做一次。
    int (*Evaluate)(void* self);

    // 可选：强引用归零时调用（语义 = C++ 析构），此时对象字段仍完整。
    // **不要在里面对 self 做释放**；Initialize 返回 false 时不会调用。
    void (*Destroy)(void* self);
} RequirementDesc;

#define HOOK_API_LIST(X) \
    X(InstallHook, bool, (void* targetFunc, void* detour, void** original), kCommon) \
    X(BroadcastMessage, void, (const char* topic, const void* data, size_t len), kCommon) \
    /* handler 必须位于 Loader 跟踪的插件模块中，以其所属插件作为注册 owner。 \
       地址固定为该插件的 DLL 文件名（去掉最后的扩展名，UTF-8、区分大小写）， \
       不接受自定义地址；同插件重复注册替换旧回调。 \
       空回调、未跟踪/已停用/已隔离的插件、保留名 "Loader" 或其它插件已占用的同名地址返回 false。 \
       OnLoad 返回后，导出的 OnMessage 在同一地址自动登记并替换显式回调。 \
       预发布插件须用当前头文件重新编译。 */ \
    X(RegisterMessageHandler, bool, (MessageHandlerFn handler), kCommon) \
    X(SendMessageTo, void, (const char* pluginName, const char* topic, const void* data, size_t len), kCommon) \
    X(IsImageLoaded, bool, (HookImageId image), kCommon) \
    X(GetImageInfo, bool, (HookImageId image, HookImageInfo* outInfo), kCommon) \
    X(ResolveByRva, void*, (HookImageId image, uintptr_t rva), kCommon) \
    X(ResolveByName, void*, (HookImageId image, const char* name), kCommon) \
    /* ---- Image resolution extensions ---- \
       不修正 + 段限定：原始 RVA 直接解析（镜像相对或段相对），不走 pdata 矫正。 */ \
    X(ResolveByRvaEx, void*, (HookImageId image, uintptr_t rva, HookImageSection section), kCommon) \
    /* AOB 特征搜索：pattern 形如 "48 8B ?? ?? 74 ?? E8"（?? 通配符），在指定段搜第 index 个命中。 \
       每字节两字符：?? 整字节通配，4? / ?F 分别固定高/低半字节；十六进制字母大小写均可。 \
       字节间可用空格、Tab、逗号分隔或直接相连；格式错误或未命中返回 nullptr。 \
       index 从 1 起（0 视为 1），按地址升序计数；命中数不足 index 时返回 nullptr 并记日志。 */ \
    X(ResolveByPattern, void*, (HookImageId image, const char* pattern, HookImageSection section, uint32_t index), kCommon) \
    /* 注册全局变量捕获：hook providerAddress，运行时用机器码生成 stub 捕获其第 paramIndex 个 \
       **整数**寄存器参数（rcx/rdx/r8/r9，即 paramIndex 0-3），写入 out 指向的 void*。 \
       浮点参数抓不到：它们在 xmm0-3 里，不在捕获范围。 \
       **对目标函数透明**：慢路径在调用分发器前后完整保存/恢复整数参数寄存器与 xmm0-3， \
       所以无论有无捕获、分发器内部做了什么（加锁、写槽、失败日志），被 hook 的函数拿到的 \
       参数都与不挂钩时一致。 \
       providerAddress 是【绝对地址】（插件自行用 Resolve* 等入口取址后再传进来），且必须是 \
       可执行的函数入口：Loader 只探页属性（可读 + 落在可执行页），不做任何名字/符号/映像解析。 \
       同一 providerAddress 只 hook 一次，后续注册的 out 追加到列表，触发时统一赋值。 \
       返回 false = 注册失败（地址为空/不可读/不在可执行页、paramIndex > 3、out 槽不可写、 \
       目标属于正在拆除的 GameCore、或该地址对调用方不开放等）。 \
       out 槽须位于注册插件的模块内；卸载/隔离只移除该插件的槽，保留其它插件的共享订阅。 \
       最后一个订阅移除后才摘钩；GameCore 重载只清除落在当前 GameCore 映像内的订阅 \
       （exe/常驻模块域上的订阅保留），GameCore 域订阅须在下一次 GameCore 插件加载（OnLoad）时重新注册。 */ \
    X(RegisterGlobalCapture, bool, (void* providerAddress, uint32_t paramIndex, void** out), kCommon) \
    /* 按 vtable 符号名（demangled/mangled）解析第 index 个虚函数槽位（0 起）： \
       定位 vtable 地址（版本一致恒等，跨版本走槽位结构匹配），读 [vtable + index*8] 的 \
       槽函数指针并返回。index 超出 vtable 槽位数时打日志并返回 nullptr。 */ \
    X(ResolveByVTable, void*, (HookImageId image, const char* vtableSymbol, uint32_t index), kCommon) \
    /* 给引擎已有的 C++ Lua 对象挂方法。pushMethodsSymbol 是【完整符号名】， \
       如 "GameCore::Lua::IUnit::PushMethods"——不做任何推导，原样交给符号解析， \
       因此目标不叫 "::PushMethods" 时也能挂。 \
       sigType 说明该 PushMethods 的签名形态（kHookApiPushNoManager / kHookApiPushWithManager）， \
       必须与该符号的实际签名一致——选错不会报错，但参数会整体错位。 \
       Failed：本次没有安装任何方法（GameCore 未就绪、符号解析失败，或与同一 target 上 \
       的既有定义冲突）；Installed：本次已安装。 \
       同 owner + target + exposedName 的相同定义重复调用幂等；同 target 的同名 \
       不同定义（包括不同 owner）整批拒绝。函数和 internalName/exposedName 均须非空。 \
       参数由 Loader 复制。原 PushMethods 由 Loader 自动调用，本接口不再返回其 \
       trampoline；预发布插件须按当前头文件重新编译。 */ \
    X(PushLuaMethods, HookApiPushMethodsResult, (const char* pushMethodsSymbol, int sigType, const LuaMethodInfo* methods, uint32_t count), kGameCore) \
    /* 注册 GameCore 的 gameplay 脚本环境里的全局：fn 在 GameCore 调用        GameCore::Lua::Utility::RegisterScriptData 时被顺带执行，参数 L 是那一侧的 lua_State。        每局换局后由引擎重新调用注册入口，Loader 会按当次仍存在的登记重装钩子。        只对 GameCore 类别可见（Global 插件拿不到这个成员）。 */ \
    X(RegisterGameCoreScriptForGamePlay, void, (ScriptGlobalsFn fn), kGameCore) \
    /* 同上，但接进 GameCore 的 UI 脚本环境（GameCore::Lua::Utility::RegisterScriptDataForUI），        lua_State 是 GameCore 侧界面脚本用的那个，与 gameplay 不是同一个。 */ \
    X(RegisterGameCoreScriptForUI, void, (ScriptGlobalsFn fn), kGameCore) \
    X(LuaPushNamedCClosure, void, (void*, void*, int, const char*, int), kCommon) \
    X(LuaCheckInteger, int, (void*, int), kCommon) \
    X(LuaCheckNumber, double, (void*, int), kCommon) \
    X(LuaSetField, void, (void*, int, const char*), kCommon) \
    X(LuaGetTop, int, (void*), kCommon) \
    X(LuaDoString, int, (void*, const char*), kCommon) \
    X(LuaToBoolean, int, (void*, int), kCommon) \
    X(LuaPushNumber, void, (void*, double), kCommon) \
    X(LuaPushInteger, void, (void*, int), kCommon) \
    /* LuaError = luaL_error：**raise，不返回**（longjmp，不是普通返回）。 \
       不得在 Loader 持有回调帧的入口里调用（RegisterGlobalScript / RegisterGameCoreScriptFor* / \
       GameEventPushFn / 消息 handler）：longjmp 会跳过那些帧里的 C++ 析构，PluginInFlight::Guard \
       与 SharedDetourActivity 的计数会永久不减，之后 WaitAll / WaitForDetourDrain 永久阻塞。 \
       需要「参数不合法就退出」时用 LuaType 判断后正常 return，别用 raise。 \
       同类（类型不符时会 raise）：LuaCheckLString / LuaCheckInteger / LuaCheckNumber / LuaCheckTable。 */ \
    X(LuaError, void, (void*, char const*, ...), kCommon) \
    X(LuaPushFString, char const*, (void*, char const*, ...), kCommon) \
    X(LuaCheckLString, char const*, (void*, int, unsigned __int64*), kCommon) \
    X(LuaToUserData, void*, (void*, int), kCommon) \
    X(LuaGetField, void, (void*, int, char const*), kCommon) \
    X(LuaPop, void, (void*, int), kCommon) \
    X(LuaCreateTable, void, (void*, int, int), kCommon) \
    X(LuaToCFunction, void*, (void*, int), kCommon) \
    X(LuaCheckTable, void, (void*, int), kCommon) \
    X(LuaObjLen, unsigned long long, (void*, int), kCommon) \
    X(LuaGetTable, void, (void*, int), kCommon) \
    /* Correct protected C call: callback receives L; userdata is passed to the engine \
       as a full-width pointer. Returns 0 on success, the engine's positive Lua status \
       on error, or kHookApiLuaCall* for invalid arguments / missing imports. \
       Call on the thread owning L; L and callback must be non-null; userdata may be null. */ \
    X(LuaCPcall, int, (void* L, LuaMethodFunc callback, void* userdata), kCommon) \
    /* Lua 引用：把栈顶的值存进 t 指向的表，返回引用号（>=1），栈顶随之弹出。 \
       t 是【表在栈上的位置】，支持伪索引：-10000 = registry、-10001 = 环境、 \
       -10002 = globals（即 kHookApiLuaGlobal）；负数按栈顶算、正数按栈底算。 \
       ⚠ 传 -1 之类的"值的位置"是错的：引擎会把它当表去索引，内部再按指针解引用 \
       -> 访问违例（0xC0000005）。要用全局表就传 kHookApiLuaGlobal。 \
       语义来源：HavokScript_FinalRelease.dll 的 hksi_luaL_ref 反编译（非标准 Lua， \
       但参数含义与 luaL_ref 一致，且额外支持上述伪索引）。 */ \
    X(LuaRef, int, (void*, int), kCommon) \
    X(LuaPcall, int, (void*, int, int, int), kCommon) \
    X(LuaPushValue, void, (void*, int), kCommon) \
    X(LuaRawGetI, void, (void*, int, int), kCommon) \
    /* Lua 释放引用：参数顺序是 (t = 表位置, ref = 引用号)，与 luaL_unref 一致。 \
       ref < 0 时忽略。t 用与 LuaRef 相同的伪索引（通常 kHookApiLuaGlobal）。 */ \
    X(LuaUnref, void, (void*, int, int), kCommon) \
    X(LuaSetTable, void, (void*, int), kCommon) \
    X(LuaIsNumber, int, (void*, int), kCommon) \
    X(LuaToNumber, double, (void*, int), kCommon) \
    X(LuaIsUserData, int, (void*, int), kCommon) \
    X(LuaOpenDebug, int, (void*), kCommon) \
    X(LuaToInteger, int, (void*, int), kCommon) \
    X(LuaType, int, (void*, int), kCommon) \
    X(LuaOptInteger, int, (void*, int, int), kCommon) \
    X(LuaSetHook, int, (void*, void*, int, int), kCommon) \
    X(LuaGetHook, void*, (void*), kCommon) \
    X(LuaGetHookMask, int, (void*), kCommon) \
    X(LuaGetHookCount, int, (void*), kCommon) \
    X(LuaCheckPlayerId, int, (void*, int), kCommon) \
    X(LuaPushBoolean, void, (void* L, bool value), kCommon) \
    X(LuaPushLightUserData, void, (void* L, void* ptr), kCommon) \
    /* ---- Utility and Lua convenience extensions ---- */ \
    X(Log, void, (const char* format, ...), kCommon) \
    /* 是否开启了开发调试日志（config.ini 的 [Loader] ENABLE_DEBUG_LOG，默认 false）。 \
       插件把它当成"逐条/每帧"日志的总闸：这类日志量极大（实测一个路线刷新回调就能 \
       刷掉三百多行），常开会把真正有用的信息淹掉，所以默认关闭、由开发者手动开。 \
       常驻的少量日志（初始化、hook 安装、失败原因）不受它影响，始终输出。 \
       返回值在进程内恒定：改 ini 需要重启游戏才生效。 */ \
    X(IsDebugLogEnabled, bool, (void), kCommon) \
    X(LuaPushCFunctionField, void, (void* L, int tableIndex, const char* fieldName, void* fn, const char* internalName), kCommon) \
    X(LuaNewGlobalTable, void, (void* L, const char* globalName, int narr, int nrec), kCommon) \
    X(LocalizationLookup, void*, (void* outLocString, const char* key), kCommon) \
    X(LocStringBytes, uint32_t, (void), kCommon) \
    X(LocCreate, void*, (void), kCommon) \
    X(LocDestroy, void, (void* loc), kCommon) \
    X(LocLookup, void*, (void* loc, const char* key), kCommon) \
    X(LocPushArgument, int, (void* loc, const char* arg), kCommon) \
    X(LocToUtf8, const char*, (void* loc), kCommon) \
    X(GetPlayer, void*, (int playerId), kGameCore) \
    /* 字符串哈希：不再解析 GameCore 符号，改为 Loader 内部实现的原生 CRC32（raw， \
       无最终异或，与官方 GameCore::Utilities::MakeHash 逐位一致）。对局前/重载后都能算。 */ \
    X(MakeHash, uint32_t, (const char* str), kCommon) \
    /* 原始字节补丁（单层存档，见 patch registry）。两个槽在 Loader 的静态 HookAPI 表 \
       （g_hookApi，编译期常量初始化）里一次性填好，运行期不再改表。 */ \
    X(Patch, bool, (void* target, const void* bytes, size_t len), kCommon) \
    X(Unpatch, bool, (void* target), kCommon) \
    /* GameEvents：纯登记 + 插件端手动触发。name 为 GameEvent 名（如 "MyCustomEvent"）， \
       最长 95 个字节（不含结尾 NUL）；超长名称直接返回 false，不会截断或占用槽位。 \
       RegisterGameEvent：登记 Lua 侧构造参数事件（任意类型/个数，字符串键表/嵌套/数组）。 \
       pushFn 往 Lua 栈压参数并返回个数（0 = 无参调用），runtime 负责活跃 state 获取、 \
       锁协议、GameEvents[name].Call、栈清理（见 C++ 区 GameEventPushFn 说明）。 \
       返回 false = 注册失败（未就绪/无空槽/无 owner 等）。同名重复注册幂等返回 true。 */ \
    X(RegisterGameEvent, bool, (const char* name, GameEventPushFn pushFn), kGameCore) \
    /* TriggerGameEvent：手动触发一次（必须先注册——回查注册记录拿 pushFn，未注册返回 false）， \
       payload 传给注册时的 pushFn（payload 同步解析，仅在本调用期间有效；pushFn 为 null = 无参调用）。 \
       插件回调与 Lua 调用的 SEH/C++ 异常由 Loader 截获并返回 false。 \
       GameCore 锁状态无法判定时（EngineUtility 解析失败或取/放锁调用异常）拒绝执行并返回 false： \
       宁可漏触发，也不在持锁状态下重入 Lua（可能自死锁或破坏 Lua 状态）。 \
       必须在游戏线程调用——Lua 状态非线程安全。 */ \
    X(TriggerGameEvent, bool, (const char* name, const void* payload), kGameCore) \
    /* 引擎的**主 Lua VM**（exe 全局 LuaSystem::LuaScriptSystem 单例的 +0x10，RVA 0x2D08F88）。 \
       这是**进程级** state：由 lua_newstate() 在 Civ6App::GUIInit 时创建一次，只在 \
       Civ6App::GUIShutdown 时 lua_close —— **换局不会让它失效，也不会被重写** \
       （全 exe 只有一处写 +0x10，就是 Setup 里 lua_newstate 之后那一次）。 \
        \
       名字来源于引擎自己：结构体成员就叫 m_pkMainLuaState，Tuner 注册时给的字符串名是 \
       "Main State"。官方 GameCore::ScriptSystem::CallHook 也是读它： \
       mov rax, cs:ms_apSingletonInstance ; mov rcx, [rax+10h] ; jmp GameEventLibrary::CallHook \
       本接口按同款方式每次实时读单例槽再取 +0x10（槽会在 GUIShutdown 时被清零并 lua_close， \
       所以绝不能缓存返回的指针）。 \
        \
       【别和"每局 thread state"混淆】Civ6 确实是多 lua_State 引擎，但那些是 \
       lua_newthread(main_state) 派生出来的 coroutine：GameCore 每局用 \
       IScriptSystem1::CreateLuaThread 建、结束时 FreeLuaThread 回收，**换局必失效**。 \
       本接口返回的不是它们。若插件持有的是某个 thread state，那才是会崩的场景。 \
        \
       **Global 与 GameCore 两类插件都可调用，不限类别。** 这个 state 是进程级的，常驻插件 \
       持有它不会因换局而悬垂（这正是它与 §地址域门 所防的"GameCore 短命域地址"的根本区别）。 \
       之所以早先一度给它加类别门，是因为把"GameCore.dll 用 Lua::ms_CriticalSection、 \
       exe 用 Lua::Details::LockAccess，是两个不同临界区实例"误当成了类别问题——那其实是 \
       **线程**问题：约束是"仅游戏线程调用"，与插件类别无关，类别门拦不住跨线程调用。 \
        \
       仅游戏线程调用（Lua 状态非线程安全）。未就绪（GUIShutdown 之后 / 尚未 GUIInit） \
       返回 nullptr。 */ \
    X(GetMainLuaState, void*, (void), kCommon) \
    /* Lua nil 入栈（hks ?hksi_lua_pushnil 导出）。参数打包回调里构造 nil 参数用。 */ \
    X(LuaPushNil, void, (void* L), kCommon) \
    /* ---- 符号库状态查询 ---- \
       内置符号库（sidecar）与指定映像的匹配状态，见 HookApiSymbolDbState 各值说明。 \
       返回 kHookApiDbNoContext = 该映像根本没有符号数据；kHookApiDbBuildFailed = 有数据但 \
       本次会话建表失败。两者都意味着该映像上的 ResolveByRva/ResolveByName 会返回 nullptr。 \
       纯查询，不加锁竞争、不改任何状态，可在任意线程调用。 */ \
    X(GetSymbolDbState, HookApiSymbolDbState, (HookImageId image), kCommon) \
    /* 跨版本对齐的匹配率（已匹配的 .pdata 条目数 / 总条目数），取值 [0.0, 1.0]。 \
       仅 kHookApiDbCrossVersion 状态下是"部分匹配"的度量；此时 1.0 表示全部对齐。 \
       非跨版本状态返回：Identical -> 1.0（恒等映射，无失配），其它 -> 0.0（无数据/不可用）。 \
       用于诊断与降级策略；单点能否解析仍以 ResolveByRva/ResolveByName 的返回值为准。 */ \
    X(GetSymbolDbMatchRatio, double, (HookImageId image), kCommon) \
    /* ---- 捕获订阅的反向操作 ---- \
       撤销本插件先前在该 provider 上注册的一个捕获订阅，参数与 RegisterGlobalCapture 对称。 \
       匹配条件是 (providerAddress, out, 调用插件 owner) 三者同时相同：别人的槽撤不掉， \
       写错 out 只会返回 false 并记日志。成功返回 true；未注册过 / 不匹配 / provider 上没有 \
       站点时返回 false。 \
       **只摘订阅、不物理摘钩**：站点与 stub 永不释放（stub 内嵌了 &HookSite），最后一个订阅 \
       移除后 hasCapture 翻回 false，下一次调用即回到无捕获的快路径。 \
       out 槽须位于调用插件模块内；撤销不会因为"目标域正在拆除"而被拒。 \
       插件卸载/隔离时 Loader 会按 owner 自动清掉剩余订阅，因此这是可选的提前释放手段。 */ \
    X(UnregisterGlobalCapture, bool, (void* providerAddress, void** out), kCommon) \
    /* ---- 全局（引擎域）脚本注册 ---- \
       把 fn 登记到 exe 的每个 Lua 环境。与 GameCore 那两个入口的区别：它们接的是 \
       GameCore.dll 的脚本注册（gameplay / UI 各一个 state，每局重建）；本入口面向引擎侧， \
       Global 与 GameCore 两类插件都能用。 \
       **每个环境各跑一次**：引擎给每个脚本环境单独建 lua_State（FrontEnd / MainMenu / \
       Options / 对局 gameplay …），各自持有独立的环境表——挂在一个环境上的接口别的环境 \
       访问不到。Loader 因此对每个新环境都调一次 fn，L 就是那一个环境的 lua_State。 \
       所以回调里应当每次往传入的 L 挂，不要缓存第一次的 L 反复使用。 \
       每个 state 只跑一次（同一环境重复触发不会重复执行），state 重建后重跑。 \
       回调指针须来自调用插件模块；插件卸载/隔离时按 owner 自动摘除。 \
       **Global 专属**：GameCore 插件编译期看不到这个成员（对局里的脚本注入请用 \
       RegisterGameCoreScriptForGamePlay / ForUI）。 */ \
    X(RegisterGlobalScript, void, (ScriptGlobalsFn fn), kGlobal) \
    /* ---- Lua 表遍历 ---- \
       Lua 5.1 lua_next 的直接封装，用于遍历【哈希表】（LuaObjLen 只给序列长度，遍历不了）。 \
       栈契约照搬 Lua 5.1：调用前栈顶必须是 key（首轮压 nil），index 是表在栈上的位置； \
       返回 1 时 key 已被弹出、下一组 key/value 已压栈（value 在栈顶，key 在其下）； \
       返回 0 时 key 已被弹出、遍历结束。典型写法： \
         LuaPushNil(L); while (LuaNext(L, tblIndex)) { /* value at -1, key at -2 *\/ \
             ... LuaPop(L, 1); } \
       注意 value 必须由调用方弹出，next 自己不会弹它（否则遍历会跳项）。 \
       导入缺失时恒返回 0（表现为空表），不崩溃。 */ \
    X(LuaNext, int, (void* L, int index), kCommon) \
    /* ---- 自定义 Effect 注册（机制层）---- \
       让 GameCore 插件注册自己的 EFFECT_*，不必自己逆向 effect 虚表 / 工厂对象 / \
       shared_ptr 控制块的布局。Loader 代做这些，插件写三个必填回调 + 一个可选析构。 \
       desc 是 ModifierEffectDesc（见本文件上方 C++ 区定义），字段： \
         structSize  = sizeof(ModifierEffectDesc)，兼作 ABI 版本 \
         typeName    = SQL 里 KIND_EFFECT 的名字（最长 95 字节） \
         objectSize  = 每实例对象字节数；前 8 字节由 Loader 放 vtable，插件不要覆盖 \
         subjectCount / subjects[] = 要 Loader 转换哪些接口（16 字节 GUID 数组，最多 8 个）。 \
           Loader 在进 Apply 之前逐个 QueryInterface 好，插件侧不写 QI 逻辑 \
         Initialize / Apply / Remove = 三个回调，**都必填**；Apply/Remove 收的是 \
           const ModifierSubjects*（已转换好的接口集合），不是 shared_ptr \
         Destroy     = 【可选】析构对象内部持有的资源（string/vector/句柄/订阅）， \
           强引用归零时调用，等价于 C++ 析构函数。对象是 POD 就传 nullptr。 \
           **不要在里面 free/delete self** —— 内存由 Loader 统一释放。 \
       为什么三个都必填：Initialize 拿到的 EffectParameters 是栈对象，返回即失效， \
       插件必须自己决定抄走哪些参数；Apply/Remove 是业务语义，Loader 无法代劳， \
       尤其 Remove —— 改状态的 effect 必须在这里做 Apply 的逆运算。 \
       幂等：同名重复注册返回 true。失败返回 false 且不留半个注册。 \
       调用时机：GameCore 映像 attach 之后（插件 OnLoad 里调即可）。 */ \
    X(RegisterModifierEffect, bool, (const ModifierEffectDesc* desc), kGameCore) \
    /* ---- 自定义 Requirement 注册（机制层，与上面的 Effect 对称）---- \
       desc 是 RequirementDesc（见本文件上方 C++ 区定义），字段： \
         structSize = sizeof(RequirementDesc)，兼作 ABI 哨兵 \
         typeName   = SQL 里 Requirements.RequirementType（最长 95 字节） \
         objectSize = 插件私有数据字节数，从实例 +0xA8 起；0 = 只用基类 \
         Initialize / Evaluate = 槽 [21] / [22]，两个都必填 \
         Destroy    = 【可选】析构插件自己的资源（等价 C++ 析构） \
       幂等：同名重复注册返回 true。失败返回 false 且不留半个注册。 \
       时机：必须在 OnLoad 里调 —— RequirementLibrary 构造时对 \
       Registry<IRequirementFactory> 拍哈希快照，之后进去的工厂查不到。 \
       **不要**把它跟 RegisterModifierEffect 的时机混为一谈：effect 的注册表 \
       在工厂创建时才查，requirement 的库是一次性快照。 */ \
    X(RegisterRequirement, bool, (const RequirementDesc* desc), kGameCore)

// ---------------- 插件类别声明（编译期强制） ----------------
// 成员生成依赖类别，所以这个检查必须出现在结构体【之前】。
#if !defined(CIV6_PLUGIN_GLOBAL) && !defined(CIV6_PLUGIN_GAMECORE) && !defined(CIV6_HOOKAPI_BUILD_IMPL)
#error "CIV6: 必须声明插件类别：在工程预处理宏里定义 CIV6_PLUGIN_GLOBAL 或 CIV6_PLUGIN_GAMECORE"
#endif

// ---------------- 类别门禁（编译期） ----------------
// Global 下 GameCore 专属成员【不生成】，于是 api->GetPlayer(...) 直接报
// C2039"不是 HookAPI 的成员"。与旧实现不同：旧实现靠文件末尾的 #define 重命名成员名
// （在使用点生效），新实现必须在结构体之前定值——成员集本身就依赖类别。
//
// 两个宏的参数名与清单列一一对应：
//   entryName   入口名（如 InstallHook）
//   returnType  返回类型
//   params      参数表，含外层括号（如 (int playerId)）
#define CIV6_HOOKAPI_MEMBER_kCommon(entryName, returnType, params) returnType (*entryName) params;
#if defined(CIV6_PLUGIN_GAMECORE) || defined(CIV6_HOOKAPI_BUILD_IMPL)
#define CIV6_HOOKAPI_MEMBER_kGameCore(entryName, returnType, params) returnType (*entryName) params;
#else
#define CIV6_HOOKAPI_MEMBER_kGameCore(entryName, returnType, params)
#endif
#if defined(CIV6_PLUGIN_GLOBAL) || defined(CIV6_HOOKAPI_BUILD_IMPL)
#define CIV6_HOOKAPI_MEMBER_kGlobal(entryName, returnType, params) returnType (*entryName) params;
#else
#define CIV6_HOOKAPI_MEMBER_kGlobal(entryName, returnType, params)
#endif

// ---------------- 插件侧表 ----------------
// 布局由本头文件决定，与 loader 内部怎么排无关。两类插件 sizeof 不同（GameCore 多 7 项），
// 没有问题：该结构体从不跨越模块边界，每个插件只用自己那一份。
// 头部两个标量保留，使 loader 的 g_hookApi 位置初始化可以原样复用。
typedef struct HookAPI {
    uint32_t apiVersion;
    uint32_t structSize;
#define X(entryName, returnType, params, category) \
    CIV6_HOOKAPI_MEMBER_##category(entryName, returnType, params)
    HOOK_API_LIST(X)
#undef X
} HookAPI;

// 本 runtime 能否服务用当前头文件编译出来的插件。OnLoad 开头调一次，返回 0 就 return 0 中止。
// 这是跨两侧的有效比较：ctx 由 loader 填，structSize / apiVersion 是插件编译进去的值。
// structSize 在偏移 0，因此"两边不是同一次构建"时它读到的是对方的 apiVersion(=1) 或
// 别的值，必然小于 sizeof(HookContext)，当场拒绝——不会把函数指针当 Query 用。
// 插件类别不在这里判——它走上面的 Civ6PluginKind 导出，loader 在 OnLoad 之前就核对过。
static inline int HookContext_IsCompatible(const HookContext* ctx) {
    if (!ctx) return 0;
    if (ctx->structSize < sizeof(HookContext)) return 0;
    if (ctx->apiVersion != CIV6_HOOK_API_VERSION) return 0;
    return 1;
}

#ifdef __cplusplus
}  // extern "C"

// HookAPI 里"入口"（函数指针）字段的数量。由清单推导，不再手工维护；
// 它的作用只剩一个：loader 的 static_assert 用它校验 g_hookApi 的位置初始化补齐了
// （聚合初始化少写几项只会静默零填，运行时就是空指针调用）。

// ---------------- 以下为 C++ 专属（模板 / lambda），必须在 extern "C" 之外 ----------------

// 入口数：从同一份清单推导，不再手工同步。
inline constexpr uint32_t CIV6_HOOK_API_ENTRY_COUNT =
#define X(entryName, returnType, params, category) +1u
    HOOK_API_LIST(X)
#undef X
    ;

// 解析入口：把 ctx 里的 82 个名字逐个查回来，填满本模块私有的表，返回它。
// 查不到的名字置 nullptr（绝不会是野指针），插件用 HookAPI_RequireAll 声明真正依赖的项。
//
// 【不提供全局 api 指针】本可以在这里放一个 `inline HookAPI* api` 让插件连声明都省掉，
// 但那会与插件里普遍使用的形参名 `api`（`void Foo(HookAPI* api)`）冲突，产生一片 C4459。
// 表指针由插件自己声明 —— 与改造前 `static HookAPI* g_api = nullptr;` 的做法一致。
//
// 【为什么是立即执行 lambda】只有 static 的"初始化"受 C++ Magic Static 保护。
// 若写成 `static HookAPI t{};` 再逐行赋值，那 79 行是普通语句，每次调用都会重跑。
// 放进初始化表达式里，整块受一次性守卫保护，首次之后退化为 lea/ret。
#pragma warning(push)
#pragma warning(disable : 4996)   // 解析器给已废弃成员赋值会自触发 C4996
inline HookAPI* HookAPI_Resolve(const HookContext* ctx) {
    static HookAPI table = [ctx]() {
        HookAPI t{};
        t.apiVersion = CIV6_HOOK_API_VERSION;
        t.structSize = static_cast<uint32_t>(sizeof(HookAPI));
        // 查到的入口按名字填进去；返回类型由 decltype(t.<入口名>) 推出，不需要清单里的 returnType。
#define CIV6_HOOKAPI_RESOLVE_kCommon(entryName, returnType, params) \
        t.entryName = reinterpret_cast<decltype(t.entryName)>(ctx->Query(#entryName));
// Global 下这些成员根本不存在，解析也必须跳过，否则 t.GetPlayer = ... 编译不过。
#if defined(CIV6_PLUGIN_GAMECORE) || defined(CIV6_HOOKAPI_BUILD_IMPL)
#define CIV6_HOOKAPI_RESOLVE_kGameCore(entryName, returnType, params) \
        t.entryName = reinterpret_cast<decltype(t.entryName)>(ctx->Query(#entryName));
#else
#define CIV6_HOOKAPI_RESOLVE_kGameCore(entryName, returnType, params)
#endif
#if defined(CIV6_PLUGIN_GLOBAL) || defined(CIV6_HOOKAPI_BUILD_IMPL)
#define CIV6_HOOKAPI_RESOLVE_kGlobal(entryName, returnType, params) \
        t.entryName = reinterpret_cast<decltype(t.entryName)>(ctx->Query(#entryName));
#else
#define CIV6_HOOKAPI_RESOLVE_kGlobal(entryName, returnType, params)
#endif
#define X(entryName, returnType, params, category) \
        CIV6_HOOKAPI_RESOLVE_##category(entryName, returnType, params)
        HOOK_API_LIST(X)
#undef X
#undef CIV6_HOOKAPI_RESOLVE_kGameCore
#undef CIV6_HOOKAPI_RESOLVE_kGlobal
#undef CIV6_HOOKAPI_RESOLVE_kCommon
        return t;
    }();
    return &table;
}
#pragma warning(pop)

// 依赖声明：只列自己真正用到的入口，缺一个就返回 false（配合 OnLoad 里 return 0 优雅退出）。
// 用成员指针而不是字符串，因此名字拼错是编译错误、IDE 能补全、重命名能跟随。
//   if (!HookAPI_RequireAll(api, &HookAPI::ResolveByName, &HookAPI::InstallHook)) return;
template <typename... M>
inline bool HookAPI_RequireAll(const HookAPI* apiTable, M... members) {
    return apiTable != nullptr && ((apiTable->*members != nullptr) && ...);
}

// ---------------- HookInfo 取址工具（header-only，只组合 HookAPI 既有入口，不占 ABI 字段）----------------

static constexpr HookInfo HookRva(uintptr_t rva) {
    HookInfo info{};
    info.kind = kHookInfoRva;
    info.u.rva = rva;
    return info;
}

static constexpr HookInfo HookVTable(const char* vtableName, uint32_t slotIndex) {
    HookInfo info{};
    info.kind = kHookInfoVTable;
    info.u.vtable.vtableName = vtableName;
    info.u.vtable.slotIndex = slotIndex;
    return info;
}

static constexpr HookInfo HookName(const char* name) {
    HookInfo info{};
    info.kind = kHookInfoName;
    info.u.name = name;
    return info;
}

// AOB 联立解法的 header 包装（表项 ResolveAobGlobal 的 inline 调用点）。


// 前置声明：定义在本函数之后（ResolveDataByAob 复用 ResolveByPattern 解 disp32）。
static inline void* ResolveDataByAob(HookAPI* apiTable, HookImageId image, const char* aob,
    uint32_t index);

// 解析一条 HookInfo：只走主路径（Rva / VTable / Name），全部经 SymbolMatch 矫正。
// 不再有 AOB 兜底 —— 定位与消歧都已内化到匹配阶段，这里再搜一遍只是重复开销。
static inline void* ResolveByHookInfo(HookAPI* apiTable, HookImageId image, const HookInfo& info) {
    if (!apiTable) return nullptr;
    switch (info.kind) {
        case kHookInfoRva:
            if (info.u.rva != 0) return apiTable->ResolveByRva(image, info.u.rva);
            break;
        case kHookInfoVTable:
            if (info.u.vtable.vtableName && *info.u.vtable.vtableName)
                return apiTable->ResolveByVTable(image, info.u.vtable.vtableName, info.u.vtable.slotIndex);
            break;
        case kHookInfoName:
            if (info.u.name && *info.u.name) return apiTable->ResolveByName(image, info.u.name);
            break;
        default:
            break;
    }
    return nullptr;
}

// 当前进程 exe 的镜像 id（Dx11 / Dx12；未识别 = kHookImageInvalid）。内部细节，不写进文档。
static inline HookImageId HookCurrentExeImage(HookAPI* apiTable) {
    if (!apiTable) return kHookImageInvalid;
    HookImageInfo info{};
    info.structSize = sizeof(HookImageInfo);
    if (apiTable->GetImageInfo(kHookImageExeDx11, &info)) return kHookImageExeDx11;
    info = HookImageInfo{};
    info.structSize = sizeof(HookImageInfo);
    if (apiTable->GetImageInfo(kHookImageExeDx12, &info)) return kHookImageExeDx12;
    return kHookImageInvalid;
}

static inline void* ResolveByHookInfoExe(HookAPI* apiTable, const HookInfoExe& info) {
    const HookImageId image = HookCurrentExeImage(apiTable);
    if (image == kHookImageInvalid) return nullptr;
    return ResolveByHookInfo(apiTable, image,
        image == kHookImageExeDx12 ? info.dx12 : info.dx11);
}

static inline bool HookAobIsHex(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

// AOB 相对寻址定位（不限映像；内部扫 .text）：
//   AOB 用 | 切分指令段；含 xx xx xx xx 的段 = 目标指令；段内恰好一组 xx（= disp32）。
//   命中 H、目标段起止字节偏移 S/E（| 不计入）、xx 组偏移 D  ->  目标 = H + E + i32[H + D]。
//   运行期 | 去掉、xx 换成 ??，交给 ResolveByPattern；命中不唯一/格式非法/目标越界 -> nullptr。
static inline void* ResolveDataByAob(HookAPI* apiTable, HookImageId image, const char* aob,
    uint32_t index = 1) {
    if (!apiTable || image == kHookImageInvalid || !aob || !*aob) return nullptr;
    constexpr int kMaxTokens = 256;
    char flat[kMaxTokens * 3 + 1];
    size_t flatLen = 0;
    int segIndex = 0;
    int byteOff = 0;
    int tokenSeg[kMaxTokens];
    int tokenByte[kMaxTokens];
    bool tokenXx[kMaxTokens];
    char tokenText[kMaxTokens][3];
    int tokenCount = 0;
    int xxFirst = -1;
    int xxCount = 0;

    const char* p = aob;
    for (;;) {
        while (*p == ' ' || *p == '\t' || *p == ',' || *p == '\n' || *p == '\r') ++p;
        if (!*p) break;
        if (*p == '|') { ++segIndex; ++p; continue; }
        const char c0 = p[0];
        const char c1 = p[1];
        if (!c0 || !c1) return nullptr;
        if (c1 == ' ' || c1 == '\t' || c1 == ',' || c1 == '|' || c1 == '\n' || c1 == '\r')
            return nullptr;   // 必须两位一组
        const bool isXx = (c0 == 'x' || c0 == 'X') && (c1 == 'x' || c1 == 'X');
        if (!isXx) {
            const bool wild0 = (c0 == '?');
            const bool wild1 = (c1 == '?');
            if (!wild0 && !HookAobIsHex(c0)) return nullptr;
            if (!wild1 && !HookAobIsHex(c1)) return nullptr;
        }
        if (tokenCount >= kMaxTokens || flatLen + 4 >= sizeof(flat)) return nullptr;
        tokenText[tokenCount][0] = c0;
        tokenText[tokenCount][1] = c1;
        tokenText[tokenCount][2] = '\0';
        tokenXx[tokenCount] = isXx;
        tokenSeg[tokenCount] = segIndex;
        tokenByte[tokenCount] = byteOff;
        if (isXx) {
            if (xxFirst < 0) xxFirst = tokenCount;
            ++xxCount;
            flat[flatLen++] = '?';
            flat[flatLen++] = '?';
        } else {
            flat[flatLen++] = c0;
            flat[flatLen++] = c1;
        }
        flat[flatLen++] = ' ';
        ++tokenCount;
        ++byteOff;
        p += 2;
    }
    flat[flatLen] = '\0';
    if (tokenCount == 0 || xxCount != 4 || xxFirst < 0) return nullptr;
    const int xxSeg = tokenSeg[xxFirst];
    for (int i = xxFirst; i < xxFirst + 4; ++i) {
        if (i >= tokenCount || !tokenXx[i] || tokenSeg[i] != xxSeg) return nullptr;
    }
    // 目标段结束偏移 E = 该段最后一个 token 的字节偏移 + 1
    int segEnd = -1;
    for (int i = tokenCount - 1; i >= 0; --i) {
        if (tokenSeg[i] == xxSeg) { segEnd = tokenByte[i] + 1; break; }
    }
    if (segEnd < 0) return nullptr;
    const int D = tokenByte[xxFirst];
    const int E = segEnd;
    if (D < 0 || D + 4 > E) return nullptr;

    void* hit = apiTable->ResolveByPattern(image, flat, kSectionText, index);
    if (!hit) return nullptr;
    int32_t disp = 0;
    memcpy(&disp, static_cast<const char*>(hit) + D, sizeof(disp));
    const intptr_t delta = static_cast<intptr_t>(E) + static_cast<intptr_t>(disp);
    const uintptr_t hitAddr = reinterpret_cast<uintptr_t>(hit);
    uintptr_t target = 0;
    if (delta >= 0) {
        target = hitAddr + static_cast<uintptr_t>(delta);
    } else {
        const uintptr_t back = static_cast<uintptr_t>(-delta);
        if (back > hitAddr) return nullptr;
        target = hitAddr - back;
    }
    HookImageInfo info{};
    info.structSize = sizeof(HookImageInfo);
    if (!apiTable->GetImageInfo(image, &info) || !info.base || !info.imageSize) return nullptr;
    if (target < info.base || target - info.base >= info.imageSize) return nullptr;
    return reinterpret_cast<void*>(target);
}

#endif
// Recommended plugin exports (not required beyond OnLoad).
// extern "C" __declspec(dllexport) int  OnLoad(HookContext* ctx);   // return 0 = init failed
// extern "C" __declspec(dllexport) void OnUnload();
// extern "C" __declspec(dllexport) void OnMessage(const char* topic, const void* data, size_t len);
//
// ABI guard (do this first thing in OnLoad; every early return means "load failed"):
//   if (!HookContext_IsCompatible(ctx)) return 0;
//   api = HookAPI_Resolve(ctx);
//   if (!HookAPI_RequireAll(api, &HookAPI::Log, &HookAPI::InstallHook)) return 0;
//   return 1;   // initialization succeeded
// This is how a plugin built from a newer header detects an older runtime instead of
// reading past the end of the table. The table itself is read-only - writing to it faults.