# HookAPI 精简方案

> 调研日期 2026-11-27。数据来自对 `Civ6DllLoader/common/HookAPI.h`、三个插件副本、
> `DllLoaderRuntime/AddressResolve.cpp` 与 `Civ6DllMods` 的实测统计。

## 一、现状测量

### 1.1 同一份头文件存在四份拷贝

| 位置 | 行数 | `X(` 条目 | 状态 |
| --- | --- | --- | --- |
| `Civ6DllLoader/common/HookAPI.h` | 1,037 | 82 | 权威 |
| `Civ6DllMods/recipes/Global/Civ6BasePlugin/dll/HookAPI.h` | 967 | **81** | 缺 `RegisterRequirement` |
| `Civ6DllMods/recipes/GameCore/Civ6BasePlugin_GameCore/dll/HookAPI.h` | 1,030 | 82 | 注释漂移 |
| `Civ6DllMods/recipes/GameCore/FourRing/dll/HookAPI.h` | 967 | **81** | 与 Global 同版本 |

`RegisterRequirement` 目前是条目表**最后一条**，所以缺它不影响前面任何 `offsetof`。
但只要有人往表**中间**插一条并只改 `common/`，三份副本里它之后的所有入口会整体错位，
插件调到 `api->LuaNext` 时拿到的就是别的函数指针。编译期完全看不出来——
loader 侧只有 `HookLoaderApi.cpp:247` 一条 `static_assert` 约束自己的 `sizeof(HookAPI)`，
没有任何东西校验插件的条目数。

**这是唯一必须修的部分，且零行为风险。**

### 1.2 82 个 ABI 入口全部在用

逐条统计 loader + 两个仓库的外部引用，最少的是 `LocPushArgument` / `LuaGetHook` /
`LuaSetHook` / `LuaGetTable` 等，各 4 处，**没有任何一条引用为 0**。

结论：入口表是 ABI，删任何一条都会让插件编译不过或错位，**不构成精简空间**。

### 1.3 `HookInfo` 字段

三份拷贝的字段集完全一致（漂移只在注释与条目，不在结构）。删除 `targetAob` 后为：

```
kind | aob | vices | viceCount | strings | stringCount | u{rva|vtable|name}
```

| 字段 | 容器内有无等价物 | 能否删 |
| --- | --- | --- |
| `aob` | 有（函数体指纹，`CorrectRva` 逐字节确认） | 函数取址已删；剩余用于数据槽 |
| `vices` | 有（`sidecar.compute_vices` → `SymbolMatch::VerifyVices`） | 能，插件 9 处手写 `HookViceAob` |
| `strings` | 有（`ResolveLeavesByStrings` 宿主集合交集） | 能，插件 3 处 |
| `targetAob` | 无 | 已删除，见下节 |

## 二、已完成：删除 `targetAob`

### 2.1 为什么可以删

`targetAob` 的语义是「命中处是引用目标的那条指令，解出 disp32 才得到地址」
（`AddressResolve.cpp` 的 `DecodeRefAob`）。它的能力已经被 callee 体系部分覆盖：

- **目标是 `E8` 直接 call 的函数** —— 已被 `vices` + 多级 callee 覆盖，
  且容器存的是 `(callIndex, calleeFuncIndex)`，指向已有函数 AOB，不重复存模式字节。
- **非 call 引用（`lea` / `mov [rip+disp32]`）** —— 未被覆盖，但目标多是全局变量，
  而容器里**没有全局符号表**，扩 vices 也索引不到。

实测所有 `HookRva` / `HookName` / `HookVTable` 调用：24 处单参、1 处两参（文档示例），
**没有任何调用点传过 `targetAob`**。字段从未被赋值，整个机制是死代码。

### 2.2 删除范围

| 位置 | 内容 |
| --- | --- |
| 四份 `HookAPI.h` | `HookInfo.targetAob` 字段、三个构造器的 `targetAob` 参数与赋值 |
| `AddressResolve.cpp` | `DecodeRefAob` 函数、`ResolveNestedCore` 的 `haveTarget` 分支 |
| `AddressResolve.h` | 嵌套消歧注释 |

**保留** `HookDecodedTargetPlausible`：插件在用它做引用型 AOB 解址后的合理性粗筛
（`GameCoreResolve.h`、`TerrainRebake.cpp`、`UnlockModelLimit*.cpp`）。

插件里 `site.targetAob` / `a->targetAob` 是**插件自定义结构**，与 `HookInfo` 无关，不动。

## 三、已完成：三档精简全部落地

### A 档：消灭三份副本

三份副本删掉，改为**每边一份**：

| 位置 | 用途 |
| --- | --- |
| `Civ6DllLoader/common/HookAPI.h` | loader 侧，编译进 runtime |
| `Civ6DllMods/include/HookAPI.h` | 插件侧，三个 recipe 共用 |

插件侧之所以放在 `include/`：三个 vcxproj 的 `AdditionalIncludeDirectories` 本来就含
`$(SolutionDir)include`，不需要任何工程改动。

**两个仓库不共享路径是有意的** —— 各自能独立签出、独立编译。代价是两份文件必须手工
保持一致，文件头已写明这条规则。当前两份 md5 相同（`cf09c2e2…`）。

### B 档：统一解析口径

`ResolveByHookInfo` 只做主路径（`ResolveByRva` / `ResolveByName` / `ResolveByVTable`），
删掉了「主路径失败后 AOB 首命中」那段。`ResolveNestedCore` 与 `ResolveEntryConjunction`
整段删除，`LoaderCore::ResolveExeTarget` 收敛成：无上下文且身份不符 -> `nullptr`，
否则只走主路径。

两套判据口径不一致的陷阱随之消失。

### C 档：删 `aob` / `vices` / `strings` 字段

`HookInfo` 现在只剩 `kind` + `union{rva|vtable|name}` 三个取址信息，
`HookViceAob` 结构一并删除，三个构造器收敛成 `HookRva(rva)` / `HookVTable(name, slot)` /
`HookName(name)`。

连带改动：

| 范围 | 处数 |
| --- | --- |
| `HookRva` / `HookName` / `HookVTable` 调用点收掉多余实参 | 55 处 / 17 文件 |
| `AddressResolve.cpp`：`TextViewState`、`PrepareTextView`、`CandSatisfiesVices`、`CandHasStrings`、`ResolveNestedCore` | 148 行 |
| `UnlockModelLimit_Common.h` 的 `ResolveSite`：删掉 AOB 兜底分支，只保留字节校验 | 1 处 |

### 验证

四个工程全部编译通过：loader、`Civ6BasePlugin_GameCore`、`Civ6BasePlugin_Global`、`FourRing`。

**未做实盘验证**：三个 mod 的实际 hook 行为要进游戏确认。

## 四、`.pdata` 折叠后的新口径

容器 version 2 起，`.pdata` 表按 `UNW_FLAG_CHAININFO` 折叠成「一段 = 一个真实函数」
（GameCore 59,083 条目 → 32,082 个函数），`PdataSig.size` 是整函数长度。
因此 `HookInfo` 里所有与「函数大小」相关的假设都要按整函数来理解，
不能再用分块长度推断函数边界。