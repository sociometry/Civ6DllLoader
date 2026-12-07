# AGENTS.md — Civ6 逆向工程约定

本文件约束在本仓库（`E:\WorkSpace\Civ6\Civ6DllLoader`，Civ6 逆向绑定工作）里必须遵守的规则。

---

## 一、符号与 RVA 必须通过 rva_to_symbol 获取

**这是硬性要求。** 所有写进代码的 mangled 符号名与 RVA，都必须来自
`tools/rva_to_symbol.exe`，不能来自 PDB 直接解析、不能手抄、不能凭记忆。

### 为什么

官方 PDB 与内置符号库**不一定对齐**。已实证的案例：

* `Civ6SDK/GameCore/Effects/ModifierSystem.h` 里 24 个 RVA 全部偏了
  （+0x17F0 ×12 / +0x17C0 ×10 / +0x1860 ×2）。
  这 24 个地址在 `rva_to_symbol` 与 IDA 里**都不是符号起点**——
  IDA 的 `lookup_funcs` 显示它们落在别的函数中段：
  `0x941950` 属于某个 lambda（起点 0x9418F0），
  `0x94EBC0` 属于 `FailedToAttachModifier`（起点 0x94EA60）。
* `Plot::Instance::GetDynamicProperties` 的 mangled 少了一个
  `Properties::Types` 枚举参数，导致符号名根本查不到，
  只能靠 RVA 兜底。补上 `W4Types@Properties@34@` 后才解析正常。

RVA 写错的后果是**静默的**：`GameCoreFunction` 先按符号名解析，
符号名成功时 RVA 永远用不到，所以错误可以长期潜伏，
只在符号库缺失、回退到 RVA 时才会跳到错误位置（从半条指令处执行 → 崩）。

### 工具用法

```bash
# 正向：RVA -> 符号
tools/rva_to_symbol.exe -gamecore 0x943110

# 批量正向（一次 100~150 个为宜，命令行超长会直接失败）
tools/rva_to_symbol.exe -gamecore {0x943110,0x950420,0x94AED0}

# 反向：符号名 -> RVA
tools/rva_to_symbol.exe -gamecore symbol '?AddModifierDefinition@ModifierSystem@GameEffects@@...'

# 双向核对
tools/rva_to_symbol.exe -gamecore check 0x943110:?AddModifierDefinition@...
```

其它映像用 `-dx11` / `-dx12`。`--list` 查看可用映像。

### 写入代码的格式

```cpp
static Civ6SDK::GameCoreFunction<Ret(__fastcall*)(Args...)> f{
    "?Mangled@@Name@@...",   // 必须由 rva_to_symbol 反查得到
    nullptr, 0x943110 };      // 必须与上面那条符号名对应
```

RVA 用途：符号名解析失败时的兜底。**两者必须指向同一个函数**。

---

## 二、校验必须落到 IDA，不能只看工具自证

`rva_to_symbol` 与 symdb 一致，不代表头文件写对了——
这次 24 个错误 RVA 正是"工具自证通过但二进制里是错的"。

改完符号后，除了工具核对，还要在 IDA 里确认：

1. `rva_to_symbol -gamecore <RVA>` 得到 mangled / demangled
2. IDA 里 `0x<imagebase> + RVA` 处反汇编，看 **label 是否等于那条 mangled**
3. RVA 必须落在**函数起点**（label 以 `?` 开头）；
   若 IDA 显示它属于别的函数（`lookup_funcs` 给出不同的起点），就是错的

### 实例与基址一律不要写死

* IDA 实例 ID 每次重启都会变，用 `instance_list` 按 `idb_path` 后缀定位目标库，
  不要在文档或代码里记 `ida-xxxxx`。
* 不同构建的 imagebase 与 RVA 不同（同一 GameCore 的不同构建，基址可能是
  `0x17F1C0000` 或 `0x180000000`）。**写进代码的 RVA 必须来自当前目标映像**；
  旧构建/对照库只用于参考结构，绝不能拿它的 RVA 写进代码。
* 本文出现的示例 RVA（如 `0x943110`）只是某次构建的举例，换构建即失效，
  用前必须对当前映像重新查询并核对。

### 符号库素材也要核验

symdb 由 IDA 导出素材（函数表 + `rdata.asm`）经 `tools/gen_symdb_json.py` 生成，
素材若来自分析有误的 IDB，会系统性偏错：

* 生成前用 PE 的 `.pdata`（函数起点的权威来源）抽查函数表 `Start` 是否对齐。
  **全部函数起点统一偏移**（如整体偏 0x10）是坏库特征，素材不可用，需从正确 IDB 重导。
* 仅微小叶子函数呈现「起点 +16 命中 pdata」多为紧邻巧合（小函数按 16 字节对齐排列），
  要结合函数尺寸与精确命中率判断，别误判为偏移。
* 函数 RVA 取自 **Demangled 表**的 `Start`（Mangled 表只用来配 mangled 名）；
  vtable 地址在 asm 无逐行地址时由自动名标签（`off_180…`）锚点 + 指令尺寸推进恢复。
* 生成后仍按上面三步在 IDA 双核对，工具自证不能替代二进制核验。

---

## 三、函数定位只用 RVA/符号；AOB 只给数据用

**函数（hook 目标、调用绑定）不再写 AOB。** 定位与消歧已全部内化到 SymbolMatch 的匹配阶段
（旧容器 + pdata 匹配 + 头哈希 + 函数体 AOB/字符串/调用者/调用图恢复），代码里只写 RVA：

    constexpr HookInfoExe kExeLoadDLL = { HookRva(0xF7B10), HookRva(0xF8850) };

`LoaderCore.h` 里写得很直白：**没有 AOB 兜底**。

### 新加/修改一个函数绑定

1. `tools/rva_to_symbol.exe -dx11 <RVA>` 取符号名，确认该 RVA 是**函数起点**
2. 写 `HookRva(0x<RVA>)`；DX12 另给一份（两变体各一行）
3. 在 IDA 里按 AGENTS §二 核对：label 等于那条 mangled、且落在函数起点

RVA 是**兜底值**：先按符号名解析，符号缺失才用 RVA。所以写错是静默的——必须按上面三步核对。

### AOB 只用于数据（全局变量、数据引用）

每条数据 AOB 都必须由 `tools/aobgen.py data` 生成并用它核对；不得手抄，也不得拿
sidecar 容器的函数指纹充当 AOB（那是从函数头取到 64 字节上限，不是「扩到唯一就停」，
实测 0x2A11E0：容器指纹 64 字节，aobgen 只要 17 字节）。

    # 生成：NAME=RVA，可一次给多个
    python tools/aobgen.py data --exe CivilizationVI.exe --slot kFoo=0x1A2B3C0 --emit-cpp

    # 跨变体核对：位移对得上才是同一个全局
    python tools/aobgen.py check --exe 旧.exe --cross 新.exe --aob "48 8D 0D ?? ?? ?? ??"

- 优先挑 `lea` 引用（`--no-lea` 可关）；disp32 通配，运行时由命中处的 disp32 现算地址
- 唯一性不足时用 `--prepend` 向前补指令
- **不要用 `--index`**：版本重排后「升序第几个」必然指错

### 掩码走内嵌 HDE64（capstone 有已知 bug，已不再使用）

`aobgen.py` 已内联 HDE64（`third_party/hde/hde64.c` 的逐语句 Python 移植 + 同一份表），单文件即可运行，不再依赖 `buildcalc.exe` 或 capstone。
而 **capstone 在带 `66` 操作数前缀的指令上会把 disp32 误报成 `disp_size=2`**
（例：`66 89 84 2b d8 31 2f 02` → `mov word ptr [rbx+rbp+0x22f31d8], ax`），
于是 36MB 级的绝对地址被当成必配字节保留，AOB 换个版本就失效。
HDE64 按 ModRM 的 mod 位判断，不受影响。

内嵌移植与 `buildcalc.exe aob` 在 3,000 个函数上逐字节对拍过，掩码完全一致。

### pdata 映射必须过字节确认（运行时行为，不是写码约定）

`CorrectRva` 命中映射后用 sidecar 的函数体指纹在候选地址处逐字节比对（mask 为通配），
不符即返回 0（fail-closed）。因为 `.pdata` 只描述栈帧、不描述函数体——
`size + unwind_hash` 相等不代表是同一个函数，整体重排时会静默配错。没有指纹的条目放行。
只比函数头前 12 字节：实测正确通过 99.80%、误接受 0.53%（8B 时误接受升到 1.13%，
17B 时通过掉到 99.55%）。

### 特殊场景写在专用函数里，不扩公共结构

「身份由谁注册了它决定」这类（典型是 GetRuleSet：5 个同码 getter 只差一个无名全局）
写在 `LoaderHooks.cpp` 的专用函数里，AOB 与字符串常量留该文件内，不进公共结构。

---

## 四、SDK 的定位：只还原官方，不加额外功能

`include/Civ6SDK/` 的职责是**按官方符号还原引擎接口**，不提供便利封装。

* 一个官方函数 → 一个绑定，签名与 mangled 名一一对应
* 不合并重载、不造便捷方法、不做缓存之外的逻辑
* 命名与官方符号对应（去掉 `?guid` 前缀与 `@@...` 后缀），
  不自创语义化的名字
* 类型缺失时用 `void*` 或保留原始结构体，不臆造

---

## 五、其它硬性约定

* 不把 GameCore 里的 `guid*Interface` 绝对地址写进插件——那些常量不在
  symdb 里，换版本就指错地方。用 `Civ6SDK/Common/Guid.h` 里的 16 字节值。
* 索引到实体的映射（QI）走 `Civ6SDK` 的 `IModifierObject::As<T>`
  或 `HookSubjectAs<T>`，不手写 QI 逻辑。
* 提交前清理临时脚本；`tools/` 下只留常驻工具。
* 临时文件与一次性脚本一律放项目根 `_tmp/`（已 gitignore），不散落在工作目录或 `tools/`；
  用完即清，提交前确保 `_tmp/` 之外无临时产物残留。
* **落盘持久化工具必须更新文档**：`tools/` 下新增或改动常驻工具，必须同步更新
  `tools/README.md`（用途、用法、产线归属、版本管理状态），让任何人能查知每个工具干什么。
  临时脚本不登记、提交前清掉。
