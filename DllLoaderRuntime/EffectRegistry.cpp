// EffectRegistry.cpp — 自定义 Effect 注册机制（机制层，无策略）。
//
// 本文件只做"把插件的三个回调接进引擎 EffectFactory 体系"这一件事，
// 不认识任何具体的 effect 名字、SQL 参数或 Lua。

#include "pch.h"
#include "EffectRegistry.h"

#include "AddressResolve.h"
#include "ImageAddress.h"
#include "PluginBoundary.h"
#include "../common/Logger.h"
#include "ScriptBridge.h"

#include <cstdint>
#include <cstring>
#include <cmath>
#include <malloc.h>
#include <string>
#include <vector>

// ===========================================================================
// 布局常量与"自己写"的两个小工具
//
// operator_new（原版 RVA 0x990900）反汇编只有四条指令：
//     add rcx, 0Fh / mov edx, 10h / and rcx, -16 / jmp _aligned_malloc
// 也就是 _aligned_malloc((n + 15) & ~15, 16)。
//
// **必须用 _aligned_malloc**：注册表持有工厂对象所有权，析构时走
// EffectFactory<T> 的 deleting destructor，那里调的是 _aligned_free。
// 换成 malloc / new 会在引擎替我们释放时崩。
//
// return_0（原版 RVA 0x8972D0）就是 xor eax,eax / ret，原版里同时填了多个
// 不同签名的虚表槽 —— 在 x64 上安全，因为返回值在 rax、参数在 rcx/rdx/r8/r9、
// 栈由调用方清理。所有空槽都可以用它。
// ===========================================================================
namespace {

constexpr int kVtSlotInitialize = 0;
constexpr int kVtSlotApply      = 5;
constexpr int kVtSlotRemove     = 6;
constexpr int kVtSlotCount      = 32;   // 与工程内既有做法一致，多留无害

// 工厂（IModifierEffectFactory）虚表槽位 —— 与 effect 对象虚表是**两套**不同的布局。
// 从 EffectFactory<AdjustUnitProperty> vftable（RVA 0xA92560）逐槽反汇编标定。
constexpr int kFactorySlotDelete      = 0;   // deleting destructor
constexpr int kFactorySlotGetTypeId   = 1;   // mov eax,[rcx+8] ; retn
constexpr int kFactorySlotGetTypeName = 2;
constexpr int kFactorySlotCreate      = 5;
constexpr int kFactorySlotValidate    = 6;

constexpr size_t kControlBlockSize = 16;   // 见 ControlBlockPrefix（已 static_assert）
constexpr size_t kVtableBias       = 8;    // vtable[-1] 是 RTTI COL
constexpr size_t kMaxTypeNameLen   = 95;   // 与 RegisterGameEvent 同口径

// 唯一的引擎符号依赖：它返回注册表 vector 的地址，我们必须往那个 vector 里塞指针。
constexpr uintptr_t kRvaRegistryGetTypes = 0x95B100;
constexpr const char* kSymRegistryGetTypes =
	"GameEffects::Registry<GameEffects::IModifierEffectFactory>::GetTypes";

// donor 的 effect 虚表：只借它的 RTTI COL 与工厂虚表布局。
constexpr const char* kSymDonorEffectVftable =
	"??_7AdjustUnitProperty@Effects@GameEffects@@6B@";

// ---------------------------------------------------------------------------
// 槽位常量：引擎对 effect 只硬依赖三个槽（见 common/HookAPI.h 的 ModifierEffectDesc）
//   [0] Initialize / [5] Apply / [6] Remove
//
// 不再借用原版各族的"域转发器"：那是两套并存的类层次（一部分族在 [5] 里 QI 后尾调用
// [12]；另一部分如 AdjustImprovementProperty 直接在 [5] 里干活），槽 12/13 不是通用
// 契约，且转发会丢掉 run。插件直接坐在 [5]/[6] 上，需要实体就自己 QueryInterface。
// ---------------------------------------------------------------------------

typedef void*(__cdecl* GetTypesFn)();

struct StdVectorPtr {
	void** begin;
	void** end;
	void** capacity;
};

// 工厂对象：与引擎 Registry::Register 逐字节同构。
//   +0x00 vtable   +0x08 typeHash
struct FactoryObject {
	void**   vtable;
	uint32_t typeHash;
};

// shared_ptr 控制块：+0x00 vtable / +0x08 strong / +0x0C weak / +0x10 起的对象。
//
// 我们**自己实现**这个控制块，不去借引擎里某个 _Ref_count_obj_alloc<T> 的虚表。
// 依据是引擎侧只用到两个槽（反汇编核实，RVA 均相对 XP2 映像）：
//   std::_Ref_count_base::_Decref  0x9BDBE0：
//       lock xadd [rcx+8] ... call [rax]        ; 强引用归零 → vtable[0]
//       lock xadd [rbx+0Ch] ... call [rax+8]    ; 弱引用归零 → vtable[1]
//   std::_Ref_count_base::_Delete_this（通用实现）：先 call [rax+10h] 再 _aligned_free(this)
//
// 也就是说控制块虚表只有 [0] _Destroy 与 [1] _Delete_this 会被调用，
// 而 [1] 在 _Ref_count_base 的实现里又是"调 [2] 再 aligned_free"的通用体。
// 全部是我们能自己写的东西，没有隐藏契约。借引擎的虚表反而带来两个风险：
//   · 那份 _Ref_count_obj_alloc<T> 的 T 不是我们的类型，_Destroy 会对错对象做析构；
//   · 靠扫描定位（2026-11-14 就因扫到 nothrow_t 字符串而崩过一次）。
struct ControlBlockPrefix {
	void*    vtable;     // 指向 g_controlBlockVtable
	uint32_t strongRefs; // +0x08
	uint32_t weakRefs;   // +0x0C（含隐式 +1）
};
static_assert(sizeof(ControlBlockPrefix) == 16, "控制块前缀必须是 16 字节");
static_assert(offsetof(ControlBlockPrefix, strongRefs) == 0x08, "强引用必须在 +0x08");
static_assert(offsetof(ControlBlockPrefix, weakRefs) == 0x0C, "弱引用必须在 +0x0C");

// 一个已注册的条目。字符串是拷贝，不引用插件内存。
struct RegisteredEntry {
	std::string typeName;
	uint32_t    typeHash = 0;
	ModifierEffectDesc desc{};
	void*       objVtable[kVtSlotCount + 1]{};   // +1 给 [-1] 的 RTTI
	void*       factoryVtable[kVtSlotCount + 1]{};
	FactoryObject* factory = nullptr;
	bool        published = false;
};

// 单实例对象大小上限。超过它更像插件把字段算错了（或想放巨型数组），
// 而每个 modifier × 每个 subject 都会按这个大小分配一次。
constexpr uint32_t kMaxObjectSize = 64 * 1024;

// 条目表：**指针 vector，无容量上限**。
//
// 为什么是指针而不是对象数组：FindByObject 靠比较 objVtable 的**地址**来反查条目，
// 而每个 effect 实例的 +0x00 已经写死了 objVtable+1。如果条目存在连续数组里，
// 扩容（或任何搬动）都会让在册的实例指向旧地址 —— 查不到条目、Destroy 被静默跳过。
// 堆上单独 new 出来的条目永不移动，地址可以稳定地被实例引用。
//
// 也没有容量上限：效果注册是个位数量级的事，vector 的摊销扩容足够；
// 早先的 kMaxEffects=64 只是为了避免搬动，现在不需要了。
std::vector<RegisteredEntry*> g_entries;

void* g_registryGetTypes = nullptr;

bool  g_vtableReady = false;

// ---- 自己写的两个工具 ----

void* __fastcall ReturnNull(void*) { return nullptr; }

void* __cdecl AlignedNew(size_t n) {
	return _aligned_malloc((n + 15) & ~size_t(15), 16);
}

// ===========================================================================
// 控制块虚表 + 两个实现
//
// 引擎从不读槽 [2]/[3]，但留满 4 槽更接近 _Ref_count_base 的真实形状。
//
// 调用次序（与引擎 _Ref_count_base 逐条一致，见 ControlBlockPrefix 上方引用的
// _Decref / _Delete_this 反汇编）：
//   强引用归零 → vtable[0] _Destroy      只析构对象，不还内存
//   弱引用归零 → vtable[1] _Delete_this  直接 _aligned_free，**不再调 _Destroy**
// 所以下面 [_Delete_this] 里刻意不重复调 _Destroy —— 否则插件的 Destroy 回调
// 会跑两次（std::string 之类二次析构是 UB，症状是堆损坏、极难定位）。
// ===========================================================================
RegisteredEntry* FindByObject(void* self);   // 定义在下方，Destroy 要按 vtable 反查条目
void ResolveSubjects(const ModifierEffectDesc& desc, const void* subjectShared,
	ModifierSubjects* out);                 // 定义在下方，ForwardApply 要用

void ControlBlockDestroy(ControlBlockPrefix* self);
void* __fastcall ControlBlockDeleteThis(ControlBlockPrefix* self, unsigned int flags);

void* g_controlBlockVtable[4] = {
	reinterpret_cast<void*>(&ControlBlockDestroy),
	reinterpret_cast<void*>(&ControlBlockDeleteThis),
	nullptr,
	nullptr,
};

// 强引用归零：析构对象本身，**不释放内存**（弱引用可能仍在）。
//
// 顺序很重要：先按 vtable 反查条目、调插件的 Destroy（此时对象字段完整），
// 最后才清 vtable —— 清早了 FindByObject 就查不到条目，Destroy 直接被跳过。
void ControlBlockDestroy(ControlBlockPrefix* self) {
	if (!self) return;
	auto* obj = reinterpret_cast<uint8_t*>(self) + sizeof(ControlBlockPrefix);

	if (RegisteredEntry* entry = FindByObject(obj)) {
		if (entry->desc.Destroy) {
			__try {
				entry->desc.Destroy(obj);
			} __except (EXCEPTION_EXECUTE_HANDLER) {
				// 插件析构里崩了也要把内存还回去，否则这批对象集体泄漏。
				Logger::Error("EffectRegistry: %s Destroy raised", entry->typeName.c_str());
			}
		}
	}

	*reinterpret_cast<void**>(obj) = nullptr;   // 让"已销毁"在调试器里可见
}

// 弱引用归零：释放整块。
// ABI 对齐 _Ref_count_base::_Delete_this：rcx = this, edx = 是否删内存。
// 这块内存是我们自己 _aligned_malloc 出来的，无论如何都要还回去，所以忽略 edx。
// **不调 ControlBlockDestroy**：强引用归零时已经调过了（见上方调用次序）。
void* __fastcall ControlBlockDeleteThis(ControlBlockPrefix* self, unsigned int /*flags*/) {
	if (!self) return nullptr;
	_aligned_free(self);
	return nullptr;
}
// ===========================================================================
// 按 typeHash 找条目
//
// 工厂的 vtable 是共享代码（每个条目各建一份，但指向同一批函数），
// 函数里唯一的身份线索就是工厂对象自己的 +0x08 typeHash。
// 这也正是引擎 GetTypeId 的实现方式（return *(uint32*)(this+8)）。
// ===========================================================================
RegisteredEntry* FindByHash(uint32_t hash) {
	if (!hash) return nullptr;
	for (RegisteredEntry* e : g_entries) {
		if (e && e->published && e->typeHash == hash) return e;
	}
	return nullptr;
}

uint32_t HashOf(const char* s) {
	// 与引擎 GameCore::Utilities::MakeHash 逐位一致的 CRC32 raw（无最终异或）。
	// 复用 ScriptBridge 的实现，避免在这里重写一遍。
	return ScriptBridge::MakeHashImpl(s);
}

// ===========================================================================
// 工厂虚表实现
//
// 槽位常量见文件上方 kFactorySlot*；这里是各自的实现。
//
// 必须覆盖的三个槽：
//   [0] deleting destructor —— registry 静态析构会 delete 每个工厂对象，
//       走 donor 的 ??_E 会用 donor 的 RTTI/大小释放我们的内存。
//   [1] GetTypeId —— donor 的实现返回 donor 的哈希，引擎查不到我们的 effect。
//   [5] Create    —— 我们自己分配控制块 + 对象。
// 其余槽沿用 return_0（与 donor 在这些槽上的行为一致）。
// ===========================================================================
uint32_t __fastcall FactoryGetTypeId(void* self) {
	if (!self) return 0;
	return *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(self) + 8);
}

// [0] deleting destructor（MSVC ??_E 的 ABI：rcx = this, edx = flags；edx&1 表示连内存一起释放）。
// 工厂对象是我们用 _aligned_malloc(16) 分配的，所以对齐释放。
void* __fastcall FactoryDelete(FactoryObject* self, unsigned int flags) {
	if (self && (flags & 1)) {
		_aligned_free(self);
	}
	return self;
}

const char* __fastcall FactoryGetTypeName(void* self) {
	auto* entry = FindByHash(FactoryGetTypeId(self));
	return entry ? entry->typeName.c_str() : "";
}

// Create 的签名由引擎决定：rcx = factory, rdx = 输出 shared_ptr, r8 = EffectParameters*
void* __fastcall FactoryCreate(void* self, void* outSharedPtr, const void* params) {
	auto* out = static_cast<void**>(outSharedPtr);
	if (out) {
		out[0] = nullptr;
		out[1] = nullptr;
	}
	if (!out) return outSharedPtr;

	auto* entry = FindByHash(FactoryGetTypeId(self));
	if (!entry || !entry->desc.Initialize) {
		Logger::Error("EffectRegistry: Create with unknown factory %p", self);
		return outSharedPtr;
	}

	// 至少 8 字节：vtable 是引擎唯一硬要求。
	const size_t objectBytes = entry->desc.objectSize > sizeof(void*)
		? entry->desc.objectSize
		: sizeof(void*);
	const size_t total = kControlBlockSize + objectBytes;

	void* mem = AlignedNew(total);
	if (!mem) {
		Logger::Error("EffectRegistry: out of memory for %s", entry->typeName.c_str());
		return outSharedPtr;
	}
	memset(mem, 0, total);

	// 控制块 16 字节：vtable 是 loader 自建的（见 g_controlBlockVtable），
	// strong = 1、weak = 1（weak 的隐式 +1 由 shared_ptr 语义要求）。
	auto* cb = static_cast<ControlBlockPrefix*>(mem);
	cb->vtable     = g_controlBlockVtable;
	cb->strongRefs = 1;
	cb->weakRefs   = 1;

	auto* obj = static_cast<uint8_t*>(mem) + kControlBlockSize;
	*reinterpret_cast<void**>(obj) = entry->objVtable + 1;   // vtable[-1] 是 RTTI

	if (!entry->desc.Initialize(obj, params)) {
		// 与 C++ 语义一致：构造失败时析构函数不跑，清理由 Initialize 自己负责。
		// （对照：引擎 EffectFactory<T>::Create 失败路径也只做 release，不调 _Destroy。）
		_aligned_free(mem);
		Logger::Log("EffectRegistry: %s Initialize returned false", entry->typeName.c_str());
		return outSharedPtr;
	}

	out[0] = obj;
	out[1] = cb;
	return outSharedPtr;
}

// ===========================================================================
// effect 虚表：把三个槽转发到对应条目的插件回调
//
// 这些函数是所有条目共用的，靠 self 的 vtable 反查条目 —— 太绕。
// 更简单可靠的做法：让每个条目有自己的 vtable 副本，函数体里遍历条目表，
// 比较入口函数指针。条目数上限 16，线性查找无所谓。
//
// 但更直接的办法是：每个条目生成**独立的转发函数**是做不到的（C++ 里没有
// 运行期生成函数体）。所以用"按 vtable 地址反查条目"：
//   已知 objVtable 在条目里，把 self 的 vtable 指针往上取一格即可比较。
// ===========================================================================
RegisteredEntry* FindByObject(void* self) {
	if (!self) return nullptr;
	void** vt = *reinterpret_cast<void***>(self);   // 指向 objVtable+1
	for (RegisteredEntry* e : g_entries) {
		if (e && e->published && e->objVtable + 1 == vt) return e;
	}
	return nullptr;
}

// ===========================================================================
// subject 转换
//
// 引擎给的是 shared_ptr<IModifierObject>，插件要的是具体接口。中间这三步
// （解引用 -> QueryInterface -> 减 8 拿子对象基址）每个原版 effect 都自己做，
// 这里统一做，插件只声明"要哪些 GUID"。
//
//   ptr   = *(void**)subjectShared
//   iface = (*(void***)ptr)[2](ptr, guid, true)     // IModifierObject::QueryInterface
//   sub   = iface - 8                               // 接口子对象基址
//
// 为什么减 8：QI 返回的是「子对象 + 8」。反汇编 Objects::Improvement::QueryInterface
// 可以看到 lea rax,[rcx+8]，其中 rcx 是 this+0x110 之类的子对象起点。
//
// 8 是"接口存在但当前不可用"的哨兵值（原版各域转发器一律判断 if (!v5 || v5 == 8)）。
// ===========================================================================
void ResolveSubjects(const ModifierEffectDesc& desc, const void* subjectShared,
	ModifierSubjects* out) {
	out->count = desc.subjectCount;
	out->_reserved = 0;
	for (uint32_t i = 0; i < HOOK_MAX_SUBJECTS; ++i) {
		out->values[i].iface = nullptr;
	}
	if (!subjectShared || !desc.subjectCount) return;

	void* ptr = nullptr;
	__try {
		ptr = *static_cast<void* const*>(subjectShared);
	} __except (EXCEPTION_EXECUTE_HANDLER) {
		Logger::Error("EffectRegistry: subject shared_ptr unreadable (%p)", subjectShared);
		return;
	}
	if (!ptr) return;

	for (uint32_t i = 0; i < desc.subjectCount && i < HOOK_MAX_SUBJECTS; ++i) {
		const void* guid = desc.subjects[i].guid;
		if (!guid) continue;

		void* iface = nullptr;
		// 逐个 QI 都包在 SEH 里：某个壳不支持某接口时原版会走 Logging::ObjectDoesNotSupportInterface，
		// 但 bad subject 不该炸穿 Loader。
		__try {
			auto** vt = *static_cast<void***>(ptr);
			typedef void* (__fastcall * QueryInterfaceFn)(void*, const void*, bool);
			if (!vt || !vt[2]) continue;
			iface = reinterpret_cast<QueryInterfaceFn>(vt[2])(ptr, guid, true);
		} __except (EXCEPTION_EXECUTE_HANDLER) {
			iface = nullptr;
		}

		if (!iface || iface == reinterpret_cast<void*>(8)) continue;
		out->values[i].iface = static_cast<uint8_t*>(iface) - 8;
	}
}

bool __fastcall ForwardInitialize(void* self, const void* params) {
	auto* entry = FindByObject(self);
	if (!entry || !entry->desc.Initialize) return false;
	return entry->desc.Initialize(self, params);
}

// 槽 5/6：把 shared_ptr<IModifierObject> 按 desc.subjects[] 逐个 QI，结果交给插件。
// 这是"原版 effect 在槽 5 里做转换"那件事的统一版本 —— 原版通常只硬编码一个 GUID
// （它们的 effect 一般只对一种对象有效），这里换成数组：同一个壳可能同时响应
// Plot/Player/Improvement（见 Objects::Improvement 的子对象布局）。
bool __fastcall ForwardApply(void* self, const void* subjectShared, int run) {
	auto* entry = FindByObject(self);
	if (!entry || !entry->desc.Apply) return false;
	ModifierSubjects subjects{};
	ResolveSubjects(entry->desc, subjectShared, &subjects);
	return entry->desc.Apply(self, &subjects, run);
}

bool __fastcall ForwardRemove(void* self, const void* subjectShared, int run) {
	auto* entry = FindByObject(self);
	if (!entry || !entry->desc.Remove) return false;
	ModifierSubjects subjects{};
	ResolveSubjects(entry->desc, subjectShared, &subjects);
	return entry->desc.Remove(self, &subjects, run);
}

// ===========================================================================
// 取址
// ===========================================================================
void* ResolveRegistryGetTypes() {
	const HookImageId image = ImageAddress::LoadedGameCore();
	if (image == kHookImageInvalid) return nullptr;

	// 主路径：demangled 名（SymbolMatch 负责跨版本矫正）。
	if (void* hit = AddressResolve::ResolveByNameCore(image, kSymRegistryGetTypes)) {
		return hit;
	}
	// 兜底：当前映像 RVA。这个符号在某些版本里查不到（静态局部变量访问器）。
	if (void* hit = AddressResolve::ResolveByRvaCore(image, kRvaRegistryGetTypes)) {
		Logger::Log("EffectRegistry: GetTypes resolved via current-image RVA");
		return hit;
	}
	return nullptr;
}

// ===========================================================================
// 组装一个条目的两套虚表
// ===========================================================================
bool BuildVtables(RegisteredEntry& e) {
	// ---- effect 对象虚表 ----
	// [-1] 必须沿用 donor 的 RTTI Complete Object Locator：
	// 原生 RTTI 消费者会读它，自己造风险高。
	void* donor = AddressResolve::ResolveByNameCore(
		ImageAddress::LoadedGameCore(), kSymDonorEffectVftable);
	if (!donor) {
		Logger::Error("EffectRegistry: donor effect vftable unresolved");
		return false;
	}
	auto* donorSlots = static_cast<void**>(donor);

	e.objVtable[0] = donorSlots[-1];              // [-1] RTTI
	for (int i = 0; i < kVtSlotCount; ++i) {
		e.objVtable[i + 1] = reinterpret_cast<void*>(&ReturnNull);
	}

	// 槽 0/5/6：插件回调直接坐上引擎真正调用的位置。
	// 不再借原版域转发器，也不再往 12/13 转发（见文件头注释）。
	e.objVtable[1 + kVtSlotInitialize] = reinterpret_cast<void*>(&ForwardInitialize);
	e.objVtable[1 + kVtSlotApply]      = reinterpret_cast<void*>(&ForwardApply);
	e.objVtable[1 + kVtSlotRemove]     = reinterpret_cast<void*>(&ForwardRemove);

	// ---- 工厂虚表（每个条目一份）----
	//
	// 引擎 IModifierEffectFactory 的真实槽位（从 EffectFactory<AdjustUnitProperty>
	// 的 vftable 0xA92560 逐槽反汇编标定，见 docs 的 RVA 表）：
	//   [0] deleting destructor      registry 的 static dtor 会 delete 每个元素
	//   [1] GetTypeId                mov eax,[rcx+8] ; retn    ← 必须覆盖，否则返回 donor 的哈希
	//   [2] GetTypeName              逐 effect 不同，走字符串常量
	//   [3] return_0
	//   [4] return_1
	//   [5] Create                   ← 必须覆盖
	//   [6] ValidateDefinition       rdx 为空时返回 5，否则 0
	//   [7] Initialize               EffectParameters const& -> bool
	//   [8..] return_0
	//
	// [0] 必须覆盖：registry 静态析构时会 delete 工厂对象，走 donor 的 ??_E 就会
	// 用 donor 的 RTTI 与大小去释放我们的内存。填入我们自己的 deleting destructor。
	e.factoryVtable[0] = donorSlots[-1];          // [-1] RTTI（沿用 donor，见 BuildVtables 头注释）
	for (int i = 0; i < kVtSlotCount; ++i) {
		e.factoryVtable[i + 1] = reinterpret_cast<void*>(&ReturnNull);
	}
	e.factoryVtable[1 + kFactorySlotDelete]     = reinterpret_cast<void*>(&FactoryDelete);
	e.factoryVtable[1 + kFactorySlotGetTypeId]  = reinterpret_cast<void*>(&FactoryGetTypeId);
	e.factoryVtable[1 + kFactorySlotGetTypeName]= reinterpret_cast<void*>(&FactoryGetTypeName);
	e.factoryVtable[1 + kFactorySlotCreate]     = reinterpret_cast<void*>(&FactoryCreate);
	return true;
}

}  // namespace

// ===========================================================================
// 对外接口
// ===========================================================================
namespace EffectRegistry {

bool Register(const ModifierEffectDesc* desc) {
	if (!desc) return false;
	if (desc->structSize < sizeof(uint32_t) * 3) {
		Logger::Error("EffectRegistry: desc.structSize too small (%u)", desc->structSize);
		return false;
	}
	if (!desc->typeName || !*desc->typeName) {
		Logger::Error("EffectRegistry: desc.typeName is empty");
		return false;
	}

	// structSize 兼作 ABI 版本哨兵：新签名（subjectShared）与旧签名（domain + entity）
	// 形参个数相同、含义不同，无法用 structSize 兼容 —— 只认当前头文件编译的插件。
	if (desc->structSize != sizeof(ModifierEffectDesc)) {
		Logger::Error("EffectRegistry: %s structSize=%u, expected %zu (plugin must be rebuilt "
			"with the current HookAPI.h)",
			desc->typeName, desc->structSize, sizeof(ModifierEffectDesc));
		return false;
	}
	const size_t nameLen = strlen(desc->typeName);
	if (nameLen > kMaxTypeNameLen) {
		Logger::Error("EffectRegistry: typeName too long (%zu, max %zu)", nameLen, kMaxTypeNameLen);
		return false;
	}
	if (!desc->Initialize || !desc->Apply || !desc->Remove) {
		Logger::Error("EffectRegistry: %s missing callback (Initialize=%p Apply=%p Remove=%p)",
			desc->typeName, reinterpret_cast<const void*>(desc->Initialize),
			reinterpret_cast<const void*>(desc->Apply),
			reinterpret_cast<const void*>(desc->Remove));
		return false;
	}

	if (desc->objectSize > kMaxObjectSize) {
		Logger::Error("EffectRegistry: %s objectSize=%u too large (max %u)",
			desc->typeName, desc->objectSize, kMaxObjectSize);
		return false;
	}

	if (desc->subjectCount > HOOK_MAX_SUBJECTS) {
		Logger::Error("EffectRegistry: %s subjectCount=%u exceeds max %u",
			desc->typeName, desc->subjectCount, HOOK_MAX_SUBJECTS);
		return false;
	}
	// guid 必须非空且 16 字节对齐（接口 UUID 是 xmmword，原版 cmpsd 要求对齐）。
	for (uint32_t i = 0; i < desc->subjectCount; ++i) {
		const void* guid = desc->subjects[i].guid;
		if (!guid) {
			Logger::Error("EffectRegistry: %s subjects[%u].guid is null", desc->typeName, i);
			return false;
		}
		if (reinterpret_cast<uintptr_t>(guid) % 16 != 0) {
			Logger::Error("EffectRegistry: %s subjects[%u].guid %p not 16-byte aligned "
				"(declare the constant as alignas(16))", desc->typeName, i, guid);
			return false;
		}
	}

	const uint32_t typeHash = HashOf(desc->typeName);
	if (!typeHash) {
		Logger::Error("EffectRegistry: MakeHash failed for %s", desc->typeName);
		return false;
	}

	// 幂等：同名已注册就直接成功。
	for (RegisteredEntry* old : g_entries) {
		if (old && old->typeName == desc->typeName) {
			Logger::Log("EffectRegistry: %s already registered", desc->typeName);
			return true;
		}
	}

	// 依赖解析（首次注册时做一次）。
	if (!g_registryGetTypes) {
		g_registryGetTypes = ResolveRegistryGetTypes();
		if (!g_registryGetTypes) {
			Logger::Error("EffectRegistry: Registry::GetTypes unresolved - nothing registered");
			return false;
		}
		Logger::Log("EffectRegistry: GetTypes=%p", g_registryGetTypes);
	}

	// 条目必须在堆上单独分配：实例的 +0x00 会写死 e.objVtable+1，
	// 条目一旦搬动，在册实例就查不到条目（见 g_entries 上方注释）。
	auto* e = new (std::nothrow) RegisteredEntry();
	if (!e) {
		Logger::Error("EffectRegistry: out of memory for entry %s", desc->typeName);
		return false;
	}
	e->typeName = desc->typeName;
	e->typeHash = typeHash;
	e->desc = *desc;
	// 字符串指针指向我们自己的拷贝，防止插件模块卸载后悬垂。
	e->desc.typeName = e->typeName.c_str();

	if (!BuildVtables(*e)) { delete e; return false; }

	// 控制块虚表是 loader 自己的静态数组（见文件上方 g_controlBlockVtable），
	// 不依赖任何引擎符号，也不需要扫描 —— 启动时打一行地址便于核对。
	if (!g_vtableReady) {
		Logger::Log("EffectRegistry: control-block vtable = %p [0]=%p [1]=%p",
			static_cast<void*>(g_controlBlockVtable), g_controlBlockVtable[0], g_controlBlockVtable[1]);
	}

	// 建工厂对象并插入注册表。
	auto* types = static_cast<StdVectorPtr*>(reinterpret_cast<GetTypesFn>(g_registryGetTypes)());
	if (!types || !types->begin || !types->end) {
		Logger::Error("EffectRegistry: registry vector unavailable");
		delete e;
		return false;
	}

	// 幂等：哈希已在注册表里（可能是别的插件注册的同名 effect）。
	for (void** it = types->begin; it != types->end; ++it) {
		auto* f = static_cast<FactoryObject*>(*it);
		if (f && f->typeHash == typeHash) {
			Logger::Log("EffectRegistry: %s already in engine registry (hash=0x%08X)",
				desc->typeName, typeHash);
			e->published = true;
			g_entries.push_back(e);
			return true;
		}
	}

	// 满容量：引擎自己的 Register<T> 会调 vector::_Reserve 按 1.5 倍扩容；
	// 这里无法安全调用 MSVC 的模板 _Reserve（thiscall 且签名依赖实例），
	// 所以满时放弃并明确记日志 —— 已知限制，不是设计意图。
	if (types->end >= types->capacity) {
		Logger::Error("EffectRegistry: engine registry full (end=%p cap=%p)",
			static_cast<void*>(types->end), static_cast<void*>(types->capacity));
		delete e;
		return false;
	}

	void* mem = AlignedNew(sizeof(FactoryObject));
	if (!mem) { delete e; return false; }
	memset(mem, 0, sizeof(FactoryObject));

	auto* factory = static_cast<FactoryObject*>(mem);
	factory->vtable   = e->factoryVtable + 1;
	factory->typeHash = typeHash;
	e->factory = factory;

	*types->end = factory;
	++types->end;

	e->published = true;
	g_entries.push_back(e);

	Logger::Log("EffectRegistry: registered %s hash=0x%08X objectSize=%u total=%llu",
		desc->typeName, typeHash, desc->objectSize,
		static_cast<unsigned long long>(types->end - types->begin));
	return true;
}

bool IsTypeRegistered(const char* typeName) {
	if (!typeName) return false;
	for (RegisteredEntry* e : g_entries) {
		if (e && e->published && e->typeName == typeName) return true;
	}
	return false;
}


// 换局/退对局：GameCore 映像即将重建，清掉本模块缓存的地址。
//
// ⚠️ 这里**不主动销毁**仍活着的 effect 实例 —— 它们由引擎的 shared_ptr 持有，
// 引擎在重建映像前会自己 release。此时若还有实例被销毁，ControlBlockDestroy
// 会查不到条目（本该如此：插件的 Destroy 是插件代码，此时插件可能已经卸载）。
// 付款方是"泄漏几个字节的对象"，换取"绝不跳野指针"。
void ResetForReload() {
	// 条目本身可以删（GameCore 映像要重建，这些虚表地址全部失效）；
	// 但**不能**在这里回收 —— 已存在的 effect 实例仍持有 objVtable+1 这个指针。
	// 所以只清列表、不 delete，等下一局重新注册。体积是每局几十字节级，
	// 与"实例指向已释放内存"相比，泄漏是完全可接受的交易。
	g_entries.clear();
	g_registryGetTypes = nullptr;
	g_vtableReady = false;
}

}  // namespace EffectRegistry