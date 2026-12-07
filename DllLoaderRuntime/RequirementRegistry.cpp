// RequirementRegistry.cpp — 自定义 Requirement 注册机制（机制层，无策略）。
//
// 本文件只做「把插件写的两个回调接进引擎的 requirement 体系」这一件事，
// 不认识任何具体的 requirement 名字、SQL 参数或业务判断。

#include "pch.h"
#include "RequirementRegistry.h"

#include "AddressResolve.h"
#include "ImageAddress.h"
#include "ScriptBridge.h"
#include "../common/Logger.h"

#include <cstdint>
#include <cstring>
#include <malloc.h>
#include <new>
#include <string>
#include <vector>

namespace {

// ===========================================================================
// 布局常量（全部实测，见 Civ6DllMods/docs/HANDOFF_RequirementTemplate.md）
//
// SimpleRequirement 基类前缀：
//   +0x00 vtable   +0x08 weak_this._Ptr  +0x10 weak_this._Rep  +0x18 int(-1)
//   +0x1C active   +0x20/+0x30/+0x40 三个 shared_ptr
//   +0x50 ProtoSignal(32B)  +0x68 state  +0x70 std::string(32B)
//   +0xA8 起才是具体类自有数据 —— 插件的私有区就从这里开始。
//
// 这套前缀**读**由本文件的 23 个槽包办、**写**由原生 ctor / Initialize / dtor 包办，
// 所以只剩 ctor / Initialize / dtor / GetTypes 四条原生符号。
// ===========================================================================
constexpr size_t kControlBlockSize = 16;   // {vtable, strong, weak}
constexpr size_t kEntrySlotOffset = 16;    // 控制块与对象之间这一格：条目指针
constexpr size_t kObjectOffset = 32;       // 对象 = 控制块 + 条目指针 + 8 字节对齐
constexpr size_t kBaseObjectSize = 0xA8;

// 基类前缀里的字段偏移：23 个槽的实现全按这张表读写。
constexpr size_t kOffVtable = 0x00;      // 实例虚表
constexpr size_t kOffWeakPtr = 0x08;     // weak_this._Ptr
constexpr size_t kOffWeakRep = 0x10;     // weak_this._Rep
constexpr size_t kOffInstanceId = 0x18;  // int
constexpr size_t kOffActive = 0x1C;      // byte
constexpr size_t kOffDefinition = 0x20;  // shared_ptr<定义>
constexpr size_t kOffSubjectDef = 0x30;  // shared_ptr<subject 定义>
constexpr size_t kOffSubject = 0x40;     // shared_ptr<subject>
constexpr size_t kOffSignal = 0x50;      // ProtoSignal（32 字节）
constexpr size_t kOffState = 0x68;       // int state

constexpr int kInstanceSlotCount = 23;
constexpr int kInstanceOnInitializeSlot = 21;
constexpr int kInstanceTestSlot = 22;

constexpr int kFactorySlotDelete = 0;
constexpr int kFactorySlotGetTypeName = 1;
constexpr int kFactorySlotCreate = 3;
constexpr int kFactorySlotExtendArguments = 4;
constexpr int kFactorySlotValidateDefinition = 5;
constexpr int kFactorySlotDeleteBase = 6;
constexpr int kFactorySlotCount = 7;

constexpr uint32_t kMaxObjectSize = 64 * 1024;
constexpr size_t kMaxTypeNameLen = 95;

// ===========================================================================
// 唯一的外部符号依赖：4 条，全是结构性下限（mangled 与 RVA 均由 tools/rva_to_symbol 核对）
//
// 只留这 4 条的理由（规格见 Civ6DllMods/docs/DESIGN_RequirementVtable.md）：
//   · ctor  —— 初始化基类前缀 + 构造 ProtoSignal（要分配引擎堆的 SignalLink）
//   · Init  —— 状态机驱动（本期保留原生；自写属可选后续）
//   · dtor  —— 析构 ProtoSignal（退订 + 引擎堆释放，跨 CRT 不可自写）
//   · GetTypes —— 静态注册表 vector 访问器（自写要硬编码 .data RVA，负收益）
//
// 已移除的 5 条（全部自写替代）：
//   · std::_Do_enable —— 自写 3 行（弱计数 +1、写 weak_this）
//   · ArgumentProcessor::GetStringValue —— 自解析定义的参数 vector
//   · ArgumentProcessor vftable —— 随自解析消失
//   · shared_ptr<IModifierDefinition>::operator= —— 随自解析消失
//   · SimpleRequirement 基类 vftable —— 23 槽整张自建
// ===========================================================================
constexpr uintptr_t kRvaCtor = 0x92EAA0;
constexpr const char* kSymCtor = "??0SimpleRequirement@Requirements@GameEffects@@QEAA@XZ";

constexpr uintptr_t kRvaInit = 0x8EF2A0;
constexpr const char* kSymInit =
    "?Initialize@SimpleRequirement@Requirements@GameEffects@@UEAA_NAEBURequirementParameters@3@@Z";

constexpr uintptr_t kRvaDtor = 0x933D60;
constexpr const char* kSymDtor = "??1SimpleRequirement@Requirements@GameEffects@@UEAA@XZ";

constexpr uintptr_t kRvaRegistryGetTypes = 0x626770;
constexpr const char* kSymRegistryGetTypes =
    "?GetTypes@?$Registry@VIRequirementFactory@GameEffects@@@GameEffects@@SAAEAV?$vector@V?$unique_ptr@VIRequirementFactory@GameEffects@@U?$default_delete@VIRequirementFactory@GameEffects@@@std@@@std@@V?$allocator@V?$unique_ptr@VIRequirementFactory@GameEffects@@U?$default_delete@VIRequirementFactory@GameEffects@@@std@@@std@@@2@@std@@XZ";

typedef void*(__cdecl* GetTypesFn)();

struct StdVectorPtr {
    void** begin;
    void** end;
    void** capacity;
};

using CtorFn = void(__fastcall*)(void*);
using InitFn = bool(__fastcall*)(void*, const void*);
using DtorFn = void(__fastcall*)(void*);

void* g_ctor = nullptr;
void* g_init = nullptr;
void* g_dtor = nullptr;
void* g_getTypes = nullptr;

bool g_ready = false;

// 共享实例虚表：23 槽**全部自建**（不再复制基类表）。
// [0..20] 见下面的槽函数；[21] / [22] 是插件的 OnInitialize / Test 转发。
void* g_instanceVtable[kInstanceSlotCount]{};

// [19] ToString 兜底：条目为空时返回它的引用。
// 必须是**稳定存储**——调用方只读不释放，但返回临时量的引用会悬垂。
const std::string kEmptyString;

struct RequirementEntry;

// 工厂对象：原生只有 8 字节 vtable；这里多挂一个条目指针给虚函数分发用。
// 引擎只经 vtable 调它（GetTypeName / Create / ValidateDefinition），不读大小。
struct FactoryObject {
    void** vtable;
    RequirementEntry* entry;
};

struct RequirementEntry {
    std::string typeName;
    uint32_t typeHash = 0;
    RequirementDesc desc{};
    void* factoryVtable[kFactorySlotCount]{};
    FactoryObject* factory = nullptr;
    bool published = false;
};

// 条目表：指针 vector。条目地址会被工厂对象与实例间接引用，必须稳定。
std::vector<RequirementEntry*> g_entries;

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------
void* AlignedNew(size_t bytes) {
    // 与引擎 operator_new（RVA 0x990900）逐条一致：
    //   add rcx,0Fh / and rcx,-16 / jmp _aligned_malloc
    return _aligned_malloc((bytes + 15) & ~static_cast<size_t>(15), 16);
}

struct ControlBlockPrefix {
    void* vtable;
    uint32_t strongRefs;
    uint32_t weakRefs;
};
static_assert(sizeof(ControlBlockPrefix) == kControlBlockSize, "控制块前缀必须是 16 字节");

RequirementEntry* EntryOfInstance(void* instance) {
    if (!instance) return nullptr;
    return *reinterpret_cast<RequirementEntry**>(static_cast<uint8_t*>(instance) - kEntrySlotOffset);
}

void* ResolveNamed(const char* name, uintptr_t rva) {
    HookImageId image = ImageAddress::LoadedGameCore();
    if (image == kHookImageInvalid) return nullptr;
    if (name && *name) {
        if (void* hit = AddressResolve::ResolveByNameCore(image, name)) return hit;
    }
    if (rva) {
        if (void* hit = AddressResolve::ResolveByRvaCore(image, rva)) {
            Logger::Log("RequirementRegistry: %s resolved via RVA 0x%llX", name ? name : "?",
                static_cast<unsigned long long>(rva));
            return hit;
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// 实例虚表：23 槽（全部自建）
//
// 身体逐条照第二节的表格实现；偏移见文件开头的基类前缀字段表。
//   · 全部 __fastcall；rcx = self；sret 槽 [16]/[17] 的 rdx = 出参缓冲。
//   · [4]/[5]/[6]/[15] 返回**成员地址**（lea），不是副本。
//   · [19] 返回 const std::string& 的**稳定存储**。
//   · 死槽 [3]/[11]/[12]/[20] 无调用点，但照样实现，不留空。
// ---------------------------------------------------------------------------

// [0] deleting dtor —— 只调引擎析构，不释放内存（内存归控制块）。
void* __fastcall SlotDeletingDtor(void* self, unsigned) {
    if (self && g_dtor) {
        using Dtor = void(__fastcall*)(void*);
        reinterpret_cast<Dtor>(g_dtor)(self);
    }
    return self;
}

// [1] Initialize —— 转发原生状态机。
bool __fastcall SlotInitialize(void* self, const void* params) {
    using Init = bool(__fastcall*)(void*, const void*);
    return g_init ? reinterpret_cast<Init>(g_init)(self, params) : false;
}

// [2] GetInstanceId
int __fastcall SlotGetInstanceId(void* self) {
    return *reinterpret_cast<int*>(static_cast<uint8_t*>(self) + kOffInstanceId);
}

// [3] SetInstanceId —— 死槽，仍须实现。
void __fastcall SlotSetInstanceId(void* self, int id) {
    *reinterpret_cast<int*>(static_cast<uint8_t*>(self) + kOffInstanceId) = id;
}

// [4] GetDefinitionRef —— 成员地址。
void* __fastcall SlotGetDefinitionRef(void* self) {
    return static_cast<uint8_t*>(self) + kOffDefinition;
}

// [5] GetSubjectDefRef —— 成员地址。
void* __fastcall SlotGetSubjectDefRef(void* self) {
    return static_cast<uint8_t*>(self) + kOffSubjectDef;
}

// [6] GetSubject —— 成员地址。
void* __fastcall SlotGetSubject(void* self) {
    return static_cast<uint8_t*>(self) + kOffSubject;
}

// [7] GetState
int __fastcall SlotGetState(void* self) {
    return *reinterpret_cast<int*>(static_cast<uint8_t*>(self) + kOffState);
}

// [8] ForceState
void __fastcall SlotForceState(void* self, int state) {
    *reinterpret_cast<int*>(static_cast<uint8_t*>(self) + kOffState) = state;
}

// [9] IsMet —— 清掉 bit1 后为 0 即 Met（引擎的状态编码）。
bool __fastcall SlotIsMet(void* self) {
    return (*reinterpret_cast<int*>(static_cast<uint8_t*>(self) + kOffState) & ~2) == 0;
}

// [10] GetProgress —— 出参进 UI 百分比，必须与 IsMet 忠实一致。
bool __fastcall SlotGetProgress(void* self, int* cur, int* max) {
    const bool met = (*reinterpret_cast<int*>(static_cast<uint8_t*>(self) + kOffState) & ~2) == 0;
    if (max) *max = 1;
    if (cur) *cur = met ? 1 : 0;
    return true;
}

// [11] Activate —— 死槽，仍须实现。
void __fastcall SlotActivate(void* self) {
    *reinterpret_cast<uint8_t*>(static_cast<uint8_t*>(self) + kOffActive) = 1;
}

// [12] Deactivate —— 死槽，仍须实现。
void __fastcall SlotDeactivate(void* self) {
    *reinterpret_cast<uint8_t*>(static_cast<uint8_t*>(self) + kOffActive) = 0;
}

// [13] IsActive
bool __fastcall SlotIsActive(void* self) {
    return *reinterpret_cast<uint8_t*>(static_cast<uint8_t*>(self) + kOffActive) != 0;
}

// [14] SupportsRemove —— 必须 false：返回 true 会让存档跳过这个 requirement。
bool __fastcall SlotSupportsRemove(void*) {
    return false;
}

// [15] GetOnStateChanged —— 稳定的 Signal 成员地址（+0x50）。
void* __fastcall SlotGetOnStateChanged(void* self) {
    return static_cast<uint8_t*>(self) + kOffSignal;
}

// [16] / [17] GetInnerRequirementSets —— sret：rcx = self，rdx = outVec。
// 官方叶子 requirement 返回的就是空 vector：24 字节清零后原样返回。
void* __fastcall SlotGetInnerRequirementSets(void*, void* outVec) {
    if (outVec) memset(outVec, 0, sizeof(StdVectorPtr));
    return outVec;
}

// [18] References —— 叶子没有内层 set，语义等价 false；仅诊断用。
bool __fastcall SlotReferences(void*, const void*) {
    return false;
}

// [19] ToString —— 返回稳定存储的引用：条目里的 typeName（条目永不释放）。
const std::string& __fastcall SlotToString(void* self) {
    RequirementEntry* entry = EntryOfInstance(self);
    return entry ? entry->typeName : kEmptyString;
}

// [20] ReturnZero —— 原生就是 xor eax,eax / retn；无确认调用点，仍须实现。
void* __fastcall SlotReturnZero(void*) {
    return nullptr;
}

// ---------------------------------------------------------------------------
// 实例虚表的两个转发槽（我们的）
// ---------------------------------------------------------------------------
bool __fastcall ForwardInitialize(void* self, const void* params) {
    RequirementEntry* entry = EntryOfInstance(self);
    if (!entry) {
        Logger::Error("RequirementRegistry: Initialize without entry (%p)", self);
        return false;
    }
    const bool ok = entry->desc.Initialize ? entry->desc.Initialize(self, params) : true;
    Logger::Log("RequirementRegistry: %s Initialize(%p) -> %d", entry->typeName.c_str(), self, ok ? 1 : 0);
    return ok;
}

int __fastcall ForwardEvaluate(void* self) {
    RequirementEntry* entry = EntryOfInstance(self);
    if (!entry || !entry->desc.Evaluate) return 1;
    const int state = entry->desc.Evaluate(self);
    if (state < 0 || state > 4) return 1;
    return state;
}

// ---------------------------------------------------------------------------
// 控制块
// ---------------------------------------------------------------------------
void __fastcall ControlBlockDestroy(ControlBlockPrefix* self) {
    if (!self) return;
    auto* object = reinterpret_cast<uint8_t*>(self) + kObjectOffset;
    RequirementEntry* entry = EntryOfInstance(object);
    if (entry && entry->desc.Destroy) {
        __try {
            entry->desc.Destroy(object);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            Logger::Error("RequirementRegistry: %s Destroy raised", entry->typeName.c_str());
        }
    }
    if (g_dtor) {
        using Dtor = void(__fastcall*)(void*);
        reinterpret_cast<Dtor>(g_dtor)(object);
    }
    *reinterpret_cast<void**>(object) = nullptr;
}

void* __fastcall ControlBlockDeleteThis(ControlBlockPrefix* self, unsigned int) {
    if (self) _aligned_free(self);
    return nullptr;
}

void* g_controlBlockVtable[2] = {
    reinterpret_cast<void*>(&ControlBlockDestroy),
    reinterpret_cast<void*>(&ControlBlockDeleteThis),
};

// ---------------------------------------------------------------------------
// 工厂虚表
//
// 工厂虚表实为 **6 个有效槽 [0..5]**：
//   [0] 删析构 / [1] GetTypeName / [2] return_0 / [3] Create / [4] ExtendArguments / [5] ValidateDefinition
// 历史上认作"第 7 槽"的那一格，其实是相邻 EffectFactory 表的 [0]。
// 实现仍然铺满 7 格（多填一格防御），所有槽先填 return_0 桩再覆盖 —— 不能留 null：
// [2] 确实会被调用（DatabaseWriter 写 requirement 数据时走 call [rax+10h]）。
// ---------------------------------------------------------------------------
void* __fastcall FactoryReturnNull(void*) { return nullptr; }

void* __fastcall FactoryDelete(void* self, unsigned int flags) {
    if (self && (flags & 1)) _aligned_free(self);
    return self;
}

const char* __fastcall FactoryGetTypeName(void* self) {
    auto* factory = static_cast<FactoryObject*>(self);
    return (factory && factory->entry) ? factory->entry->typeName.c_str() : "";
}

void* __fastcall FactoryCreate(void* self, void* outShared, const void* params);
int __fastcall FactoryValidateDefinition(void* self, const void* definitionShared);

bool __fastcall FactoryExtendArguments(void*, void*) {
    // 原生各族的 ExtendArguments 用默认值补全 SQL 里省略的参数；这里没有必填默认值。
    return true;
}

void* __fastcall FactoryCreate(void* self, void* outShared, const void* params) {
    auto** out = static_cast<void**>(outShared);
    if (!out) return outShared;
    out[0] = nullptr;
    out[1] = nullptr;

    auto* factory = static_cast<FactoryObject*>(self);
    RequirementEntry* entry = factory ? factory->entry : nullptr;
    if (!entry) {
        Logger::Error("RequirementRegistry: Create with unknown factory %p", self);
        return outShared;
    }
    if (!g_ctor || !g_init || !g_dtor) {
        Logger::Error("RequirementRegistry: engine symbols missing, Create aborted");
        return outShared;
    }

    const size_t total = kObjectOffset + kBaseObjectSize + entry->desc.objectSize;
    void* memory = AlignedNew(total);
    if (!memory) {
        Logger::Error("RequirementRegistry: %s out of memory", entry->typeName.c_str());
        return outShared;
    }
    memset(memory, 0, total);

    auto* control = static_cast<ControlBlockPrefix*>(memory);
    control->vtable = g_controlBlockVtable;
    control->strongRefs = 1;
    control->weakRefs = 1;
    *reinterpret_cast<RequirementEntry**>(static_cast<uint8_t*>(memory) + kEntrySlotOffset) = entry;

    auto* object = static_cast<uint8_t*>(memory) + kObjectOffset;
    reinterpret_cast<CtorFn>(g_ctor)(object);
    *reinterpret_cast<void**>(object) = g_instanceVtable;

    // 自写 _Do_enable（原调 std::_Do_enable，RVA 0x920340）。
    // 顺序与原生一致：先增弱计数，再写 weak_this 的 _Ptr / _Rep。
    // ctor 已把 weak_this 清零，所以旧 _Rep 必为 null，不需要 release 老控制块。
    _InterlockedIncrement(reinterpret_cast<volatile LONG*>(static_cast<uint8_t*>(memory) + 0x0C));
    *reinterpret_cast<void**>(static_cast<uint8_t*>(object) + kOffWeakPtr) = object;
    *reinterpret_cast<void**>(static_cast<uint8_t*>(object) + kOffWeakRep) = memory;

    if (!reinterpret_cast<InitFn>(g_init)(object, params)) {
        // 失败路径**不走 ControlBlockDestroy**：HookAPI.h 的契约是
        // 「Initialize 返回 false 时不调用 desc.Destroy」（构造失败时析构函数不跑，
        // 清理由 Initialize 自己负责）。之前经 ReleaseControlBlock 会误调 desc.Destroy，
        // 这里改为只跑引擎析构 + 释放控制块。
        if (g_dtor) reinterpret_cast<DtorFn>(g_dtor)(object);
        *reinterpret_cast<void**>(object) = nullptr;
        _aligned_free(memory);
        return outShared;
    }

    out[0] = object;
    out[1] = memory;
    return outShared;
}

int __fastcall FactoryValidateDefinition(void* self, const void* definitionShared) {
    // 原生实现：def && def->vt[2]() == MakeHash(类型名) ? 0 : 4。返回 4 会走
    // FailedToCreateRequirement 日志分支。
    auto* factory = static_cast<FactoryObject*>(self);
    if (!factory || !factory->entry || !definitionShared) return 4;

    void* definition = *static_cast<void* const*>(definitionShared);
    if (!definition) return 4;
    auto** vt = *reinterpret_cast<void***>(definition);
    if (!vt || !vt[2]) return 4;

    using GetTypeIdFn = uint32_t(__fastcall*)(void*);
    const uint32_t id = reinterpret_cast<GetTypeIdFn>(vt[2])(definition);
    if (id != factory->entry->typeHash) {
        Logger::Error("RequirementRegistry: %s ValidateDefinition mismatch (def=0x%08X ours=0x%08X)",
            factory->entry->typeName.c_str(), id, factory->entry->typeHash);
        return 4;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// 引擎符号与虚表
// ---------------------------------------------------------------------------
bool ResolveEngine() {
    g_ctor = ResolveNamed(kSymCtor, kRvaCtor);
    g_init = ResolveNamed(kSymInit, kRvaInit);
    g_dtor = ResolveNamed(kSymDtor, kRvaDtor);
    g_getTypes = ResolveNamed(kSymRegistryGetTypes, kRvaRegistryGetTypes);

    // 只认这 4 条：ctor / Initialize / dtor / GetTypes —— 结构性下限。
    if (!g_ctor || !g_init || !g_dtor || !g_getTypes) {
        Logger::Error("RequirementRegistry: engine symbols incomplete (ctor=%p init=%p dtor=%p types=%p)",
            g_ctor, g_init, g_dtor, g_getTypes);
        return false;
    }

    // 23 槽整张自建，不再解引用 SimpleRequirement 的基类虚表。
    g_instanceVtable[0] = reinterpret_cast<void*>(&SlotDeletingDtor);
    g_instanceVtable[1] = reinterpret_cast<void*>(&SlotInitialize);
    g_instanceVtable[2] = reinterpret_cast<void*>(&SlotGetInstanceId);
    g_instanceVtable[3] = reinterpret_cast<void*>(&SlotSetInstanceId);
    g_instanceVtable[4] = reinterpret_cast<void*>(&SlotGetDefinitionRef);
    g_instanceVtable[5] = reinterpret_cast<void*>(&SlotGetSubjectDefRef);
    g_instanceVtable[6] = reinterpret_cast<void*>(&SlotGetSubject);
    g_instanceVtable[7] = reinterpret_cast<void*>(&SlotGetState);
    g_instanceVtable[8] = reinterpret_cast<void*>(&SlotForceState);
    g_instanceVtable[9] = reinterpret_cast<void*>(&SlotIsMet);
    g_instanceVtable[10] = reinterpret_cast<void*>(&SlotGetProgress);
    g_instanceVtable[11] = reinterpret_cast<void*>(&SlotActivate);
    g_instanceVtable[12] = reinterpret_cast<void*>(&SlotDeactivate);
    g_instanceVtable[13] = reinterpret_cast<void*>(&SlotIsActive);
    g_instanceVtable[14] = reinterpret_cast<void*>(&SlotSupportsRemove);
    g_instanceVtable[15] = reinterpret_cast<void*>(&SlotGetOnStateChanged);
    g_instanceVtable[16] = reinterpret_cast<void*>(&SlotGetInnerRequirementSets);
    g_instanceVtable[17] = reinterpret_cast<void*>(&SlotGetInnerRequirementSets);
    g_instanceVtable[18] = reinterpret_cast<void*>(&SlotReferences);
    g_instanceVtable[19] = reinterpret_cast<void*>(&SlotToString);
    g_instanceVtable[20] = reinterpret_cast<void*>(&SlotReturnZero);
    g_instanceVtable[kInstanceOnInitializeSlot] = reinterpret_cast<void*>(&ForwardInitialize);
    g_instanceVtable[kInstanceTestSlot] = reinterpret_cast<void*>(&ForwardEvaluate);

    Logger::Log("RequirementRegistry: engine ready (ctor=%p init=%p dtor=%p types=%p vtable=%p self-built %d slots)",
        g_ctor, g_init, g_dtor, g_getTypes, static_cast<void*>(g_instanceVtable), kInstanceSlotCount);
    return true;
}

// 注册表里是否已有同名工厂。**只能经虚表槽 [1] 问名字**：
// 原生工厂对象只有 8 字节，按自己的布局去读 +0x08 会解引用堆上的随机数据。
bool RegistryHasType(void* typesRaw, const char* typeName) {
    if (!typesRaw || !typeName) return false;
    auto* types = static_cast<StdVectorPtr*>(typesRaw);
    __try {
        for (void** it = types->begin; it != types->end; ++it) {
            void* factory = *it;
            if (!factory) continue;
            auto** vt = *reinterpret_cast<void***>(factory);
            if (!vt || !vt[kFactorySlotGetTypeName]) continue;
            using GetTypeNameFn = const char* (__fastcall*)(void*);
            const char* name = reinterpret_cast<GetTypeNameFn>(vt[kFactorySlotGetTypeName])(factory);
            if (name && strcmp(name, typeName) == 0) return true;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Error("RequirementRegistry: registry scan raised");
        return false;
    }
    return false;
}

RequirementEntry* FindByHash(uint32_t hash) {
    for (RequirementEntry* entry : g_entries) {
        if (entry && entry->published && entry->typeHash == hash) return entry;
    }
    return nullptr;
}

void BuildFactoryVtable(RequirementEntry& entry) {
    for (int i = 0; i < kFactorySlotCount; ++i) {
        entry.factoryVtable[i] = reinterpret_cast<void*>(&FactoryReturnNull);
    }
    entry.factoryVtable[kFactorySlotDelete] = reinterpret_cast<void*>(&FactoryDelete);
    entry.factoryVtable[kFactorySlotGetTypeName] = reinterpret_cast<void*>(&FactoryGetTypeName);
    entry.factoryVtable[kFactorySlotCreate] = reinterpret_cast<void*>(&FactoryCreate);
    entry.factoryVtable[kFactorySlotExtendArguments] = reinterpret_cast<void*>(&FactoryExtendArguments);
    entry.factoryVtable[kFactorySlotValidateDefinition] =
        reinterpret_cast<void*>(&FactoryValidateDefinition);
    entry.factoryVtable[kFactorySlotDeleteBase] = reinterpret_cast<void*>(&FactoryDelete);
}

bool RegisterImpl(const RequirementDesc* desc) {
    if (!desc) return false;
    if (desc->structSize != sizeof(RequirementDesc)) {
        Logger::Error("RequirementRegistry: structSize=%u, expected %zu (plugin must be rebuilt "
            "with the current HookAPI.h)",
            desc->structSize, sizeof(RequirementDesc));
        return false;
    }
    if (!desc->typeName || !*desc->typeName) {
        Logger::Error("RequirementRegistry: typeName is empty");
        return false;
    }
    if (!desc->Initialize || !desc->Evaluate) {
        Logger::Error("RequirementRegistry: %s missing callback (Initialize=%p Evaluate=%p)",
            desc->typeName, reinterpret_cast<const void*>(desc->Initialize),
            reinterpret_cast<const void*>(desc->Evaluate));
        return false;
    }
    const size_t nameLen = strlen(desc->typeName);
    if (nameLen > kMaxTypeNameLen) {
        Logger::Error("RequirementRegistry: typeName too long (%zu, max %zu)", nameLen, kMaxTypeNameLen);
        return false;
    }
    if (desc->objectSize > kMaxObjectSize) {
        Logger::Error("RequirementRegistry: %s objectSize=%u too large (max %u)",
            desc->typeName, desc->objectSize, kMaxObjectSize);
        return false;
    }

    if (!g_ready) {
        if (!ResolveEngine()) return false;
        g_ready = true;
    }

    for (RequirementEntry* old : g_entries) {
        if (old && old->typeName == desc->typeName) {
            Logger::Log("RequirementRegistry: %s already registered", desc->typeName);
            return true;
        }
    }

    const uint32_t hash = ScriptBridge::MakeHashImpl(desc->typeName);
    if (!hash) {
        Logger::Error("RequirementRegistry: MakeHash failed for %s", desc->typeName);
        return false;
    }

    auto* entry = new (std::nothrow) RequirementEntry();
    if (!entry) return false;
    entry->typeName = desc->typeName;
    entry->desc = *desc;
    entry->desc.typeName = entry->typeName.c_str();   // 指向我们自己的拷贝，防插件卸载后悬垂
    entry->typeHash = hash;
    BuildFactoryVtable(*entry);

    void* factoryMem = AlignedNew(sizeof(FactoryObject));
    if (!factoryMem) {
        delete entry;
        return false;
    }
    memset(factoryMem, 0, sizeof(FactoryObject));
    auto* factory = static_cast<FactoryObject*>(factoryMem);
    factory->vtable = entry->factoryVtable;
    factory->entry = entry;
    entry->factory = factory;

    auto* types = static_cast<StdVectorPtr*>(reinterpret_cast<GetTypesFn>(g_getTypes)());
    if (!types || !types->begin || !types->end) {
        Logger::Error("RequirementRegistry: registry vector unavailable");
        _aligned_free(factory);
        delete entry;
        return false;
    }
    if (RegistryHasType(types, desc->typeName)) {
        Logger::Log("RequirementRegistry: %s already in engine registry", desc->typeName);
        _aligned_free(factory);
        delete entry;
        return true;
    }
    if (types->end >= types->capacity) {
        Logger::Error("RequirementRegistry: engine registry full (end=%p cap=%p)",
            static_cast<void*>(types->end), static_cast<void*>(types->capacity));
        _aligned_free(factory);
        delete entry;
        return false;
    }

    *types->end = factory;
    ++types->end;

    entry->published = true;
    g_entries.push_back(entry);

    Logger::Log("RequirementRegistry: registered %s hash=0x%08X objectSize=%u total=%llu",
        desc->typeName, hash, desc->objectSize,
        static_cast<unsigned long long>(types->end - types->begin));
    return true;
}

}  // namespace

// ===========================================================================
// 对外接口
// ===========================================================================
namespace RequirementRegistry {

bool Register(const RequirementDesc* desc) {
    // 注册过程会碰引擎注册表与别家工厂对象的虚表，任何坏指针都会 AV。
    // 这里自己兜住：只让这一个模块注册失败，不连累整个插件。
    __try {
        return RegisterImpl(desc);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Error("RequirementRegistry: register %s raised (0x%08lX), skipped",
            (desc && desc->typeName) ? desc->typeName : "?",
            static_cast<unsigned long>(GetExceptionCode()));
        return false;
    }
}

bool IsTypeRegistered(const char* typeName) {
    if (!typeName) return false;
    for (RequirementEntry* entry : g_entries) {
        if (entry && entry->published && entry->typeName == typeName) return true;
    }
    return false;
}

void ResetForReload() {
    // 不释放条目与工厂对象：引擎注册表可能仍持有它们，而 GameCore 映像马上重建。
    // 与 EffectRegistry::ResetForReload 同策略 —— 付几十字节的泄漏，换绝不跳野指针。
    g_entries.clear();
    g_ready = false;
    g_ctor = nullptr;
    g_init = nullptr;
    g_dtor = nullptr;
    g_getTypes = nullptr;
}

}  // namespace RequirementRegistry
