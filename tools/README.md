# tools/ 工具说明

> 本目录每个持久化工具的用途与用法。**新增或修改持久化工具，必须同步更新本文档**
> （AGENTS.md §四硬性约定）。gitignore 的本地脚本（gen_proxy_exports）
> 与素材目录 materials/ 也在此登记，免得「完全不知道哪个工具干什么」。

## 产线总览

symdb.json 是核心数据，有**两个消费方**，别混淆：

```
IDB ──export_materials.py──> 素材 ──gen_symdb_json.py(+PE)──> symdb.json
                                      ├─ 运行时产线：container.py（+buildcalc/aobgen）─> .xp 容器 ─> DllLoaderRuntime 加载
                                      └─ CLI 产线：gen_rva_map.py ─> rva_to_symbol.exe（zlib 内嵌）
```

- **运行时产线**用 LZMA1 信封容器（C6XC），带 pdata/头哈希/AOB，供游戏内符号解析＋跨版本矫正。
- **CLI 产线**用 zlib 内嵌单 exe，供命令行 RVA↔符号互查。buildcalc 只服务运行时产线。

## 速查表

按用途分五类。**文件都平铺在 `tools/`**：构建链、脚本互相 import、文档里的命令全都按
`tools/xxx` 写死，物理分层会连带改十几处引用，收益只是好看。

### 数据与素材（→ symdb.json）

| 工具 | 用途 | 版本管理 |
| --- | --- | --- |
| `export_materials.py` | 从当前 IDB 导出素材（函数表 + rdata.asm） | 跟踪 |
| `gen_symdb_json.py` | IDA 素材 + PE → symdb.json | 跟踪 |
| `demumble.exe` | mangled → demangled，gen_symdb_json 的修名兜底 | 跟踪 |

### 运行时产线（→ .xp 容器 → DllLoaderRuntime）

| 工具 | 用途 | 版本管理 |
| --- | --- | --- |
| `container.py` | symdb.json + PE → C6SD 容器 → .xp（含 AOB） | 跟踪 |
| `buildcalc.exe` | 构建期元数据批量计算：vices / uniqlen / aob(mask) / window / fullhash / headhash | 跟踪 |
| `aobgen.py` | **只给数据用**的 AOB 生成与校验（全局变量、数据引用） | 跟踪 |
| `lzma_selftest.c` | 验证 C6XC / LZMA1 信封链路 | 跟踪 |

### 分析与验证（离线，不启动游戏）

| 工具 | 用途 | 版本管理 |
| --- | --- | --- |
| `matchmode.cpp` | buildcalc 的 `match` 子命令：跑完整条匹配链路并打印各阶段数字（详见下节） | 跟踪 |
| `roundtrip.py` | 往返一致性测试：互证 / 矛盾 / 单向，不依赖符号名 | 跟踪 |
| `build_gate.py` | 构建可复现性闸门：重编 → 哈希对拍 → 重建容器并逐字节比对 | 跟踪 |
| `hash_selfcheck.cpp` + `hash_selfcheck_build.bat` | 构建期与运行期两份归一化哈希实现对拍 | 跟踪 |

### CLI 与 SDK

| 工具 | 用途 | 版本管理 |
| --- | --- | --- |
| `gen_rva_map.py` | symdb.json → data/rva_map.*.z | 跟踪 |
| `gen_matched.py` | 匹配结果 → data/matched.*.z（rva_to_symbol 内嵌） | 跟踪 |
| `rva_to_symbol/` + `rva_to_symbol.exe` | RVA↔符号互查（Rust，内嵌符号表） | 跟踪 |
| `gen_sdk.py` | .map 签名 + symdb 覆盖度 → SDK 绑定 | 跟踪 |
| `gen_proxy_exports.py` | 冒充 DLL 的转发导出 .cpp | 跟踪 |

### 二进制与派生文件（不入库）

| 文件 | 说明 |
| --- | --- |
| `buildcalc_new.exe` | 由 `buildcalc.cpp` + `matchmode.cpp` 现编 |
| `*.symdb.json` | 素材产物，export_materials + gen_symdb_json 生成 |
| `materials/`、`materials_old/` | IDA 导出素材（新 / 旧两套） |


### match 子命令：已验证的结论与死路（避免重复试）

**各阶段实测**（GameCore，旧容器 + 旧映像 → 线上新映像，跑一次约 10 s）：

| 阶段 | 数量 |
| --- | --- |
| 锚点 | 9,750 / 32,082 |
| 字符串反查（早） | +1,684 |
| 传播第 1 轮 | +2,708 |
| 已有映射字节校验撤销 | 1,150 |
| vice 撤销 | 4 |
| body-AOB | +9,721 |
| 叶子 AOB 单趟 | +974 |
| 段内配对补充 | ~9,400 |
| 被调集合裁决 | 203（多解放弃 48） |
| 唯一性收口 | 重复槽 40~42 条被撤 |

**当前基准**（`buildcalc match <旧映像> <新映像> <容器.xp> [imageId] --dump`）：

| 模块 | pdata | 叶子 | 合计 |
| --- | --- | --- | --- |
| DX11 | 46,382 / 46,814（99.08%） | 11,173 / 13,885（80.47%） | 94.82% |
| DX12 | 46,789 / 47,048（99.45%） | 11,069 / 13,873（79.79%） | 94.97% |
| GameCore | 32,034 / 32,078（99.86%） | 7,834 / 11,695（66.99%） | 91.08% |

准确性用 `tools/roundtrip.py` 量（不依赖符号名）：GameCore 往返 44,587 条，conf1+conf2 零矛盾，conf3 矛盾率 0.085%，叶子 0.008%。

**未匹配 pdata 的构成**（DX11，645 条）：新侧无同头哈希 0、**多头哈希 641**、
候选已被占 0、本该命中 4；其中 75 条已被叶子/传播/vtable 覆盖。
即：剩下的都是"函数头哈希在新版里能匹配到多处"的函数——模板实例、小包装。

**试过但无效的方向**（都做过量化，别再走）：

| 方向 | 结果 |
| --- | --- |
| 引用序列指纹（第几个不同 RIP 引用的序列） | 1200 条里唯一命中 3 条——序列熵太低，`(1)` 这类到处是 |
| fullHash 当搜索键 | 结构性不可行：算哈希要先知道函数长度，叶子长度正是未知量 |
| 字符串引用做多候选消歧 | 153 条有串可用，产出 0：构建路径串每次构建都变（`G:\BuildAgent\work\<hash>\...`），通用串（`vector<T> too long`）被几十个函数共享 |
| callee 单票纠正映射 | 有 AOB 指纹的 1,301 条里只 249 条通过（19%）——`callIndex` 会漂移 |
| callee 集合配对 + 传播的不动点迭代 | 配对 +5、传播 +0（v8 已把那批提前传播完） |
| callee translation（被调目标翻译） | 8 条往返矛盾 **8/8 打平**；反查候选 70.5% 交集为空、仅 10% 能唯一。详见 `docs/MATCH_BASELINE.md` §六 |

**关键认识**：孪生体（size/unwind/函数体全同）的差异藏在多级 callee 里，AOB 与头哈希对两者都通过，
字节类判据永远分不开；要吃掉这部分需要整棵调用子树的同构比对，成本是另一个量级。

## 一、符号库数据生成

### export_materials.py
在 IDA 内运行（File > Script file 或 MCP py_exec_file），从当前 IDB 直接导出 gen_symdb_json 所需素材：
`<prefix>_DemangledFunctions.txt` / `<prefix>_MangledFunctions.txt`（函数名/段/起点/长度）＋ `<prefix>_rdata.asm`（.rdata listing）＋ `<prefix>_FuncStrings.json`（函数起点 RVA → 按引用顺序的字符串列表，取 XrefsTo 反查、按引用指令地址排序）。

字符串采集**不用 `idautils.Strings()`**：该列表有条数上限，且只有被标成字符串类型的数据才收录——
实测大量字面量被标成了结构体类型（如 `aLocModifierObj` 被标成 `Vector<...>`），整类丢失。
改为扫描 `.rdata`/`.data` 里 NUL 结尾的可打印 ASCII 段（长度 ≥3），再对段起始地址做 XrefsTo 反查。
实测旧库由此多出 302 条字符串（含 `LOC_MODIFIER_OBJECT_*` 19 条、短串 609 条）。
函数名：get_name 取 mangled、demangle_name(MNG_SHORT_FORM) 取 demangled（无 mangled 者用 IDA 原名，含 :: 模板名保留 ::）；asm 由 generate_disassembly 生成。
配置优先级：脚本旁 `export_materials.job.json` `{out,prefix}` ＞ 环境变量 `CIV6_EXPORT_OUT`/`CIV6_EXPORT_PREFIX` ＞ 默认（out=materials，prefix 按模块名，GameCore_* 归一为 GameCore）。
```
IDA 内运行 tools/export_materials.py   # 默认导出到 tools/materials/
```
导出后接 gen_symdb_json.py。实测函数 RVA 与手动导出 100% 一致，可替代手动 IDA 导出。

### roundtrip.py
往返一致性测试：用**新素材**建一个反向容器，从新映像匹配回旧映像，再和正向映射比对。

    正向 X→Y，反向 Y→Z
        Z == X  → 互证（两条独立证据链结论相同）
        Z != X  → 矛盾（至少一边错）
        反向无  → 单向（不构成反证，但没被确认）

这是**不依赖符号名**的准确性度量——符号名本身也是由类似的迁移逻辑生成的，不能当标准答案。

    # 先跑正向拿 dump
    tools/buildcalc_new.exe match tools/materials_old/images/GameCore_old.dll <新DLL> \
        DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp 5 --dump _tmp/map_gc.tsv
    # 再跑往返比对（首次会构建反向容器，约 3 分钟；之后复用）
    python tools/roundtrip.py --forward _tmp/map_gc.tsv --module gamecore

实测（GameCore，2025-12）：强/中证据 22,632 条**零矛盾**，段内配对 9,384 条有 8 条矛盾，
叶子 12,549 条有 1 条。矛盾清单会逐条列出，供 IDA 抽样判定。

### gen_symdb_json.py
IDA 导出素材（`*_DemangledFunctions.txt` + `*_MangledFunctions.txt` + `*_rdata.asm`，可选 `*_FuncStrings.json`）＋配套 PE → `symdb.json`（version 4）。
给 `--strings FuncStrings.json` 时附加**全局字符串表** `strings:[去重串]` ＋每函数 `strRefs:[按序 index]`（附加字段，version 不变，向后兼容）。供运行时字符串联立消歧与 rva_to_symbol 串显示/反查。
函数 RVA 取自 **Demangled 表 Start**；vtable 槽值从 PE 实读，asm 无逐行地址时用自动名标签锚点＋指令尺寸恢复。
兼容符号式 `dq offset <name>` 与原始式 `dq <hex>h` 两种 asm 导出。
```bash
python tools/gen_symdb_json.py --dem D.txt --man M.txt --asm R.asm --strings S_FuncStrings.json --image Game.dll --out GameCore.symdb.json --demumble tools/demumble.exe --verify
```
**素材必须来自分析正确的 IDB**：生成前用 PE .pdata 抽查 Start 对齐（统一偏移＝坏库，见 AGENTS.md §二）。

### materials/（gitignore）
IDA 导出素材存放处（三映像的函数表 + rdata.asm + FuncStrings.json）。是 gen_symdb_json 的输入，不入版本管理。

## 二、运行时符号库产线（sidecar）

### 匹配阶段顺序（loader 与 buildcalc match 必须一致）

权威顺序是 `DllLoaderRuntime/SymbolMatch.cpp`（`AlignTables` → `BuildNewTable`）：

| # | 阶段 | loader 位置 | 离线镜像 |
| --- | --- | --- | --- |
| 1 | 快路径恒等 | `BuildNewTable` | 无（离线总是跑全流程） |
| 2 | pdata 锚点 + 区间划分 | `AlignTables` | v1 |
| 3 | 序言头哈希校验 | 1298 | v2 |
| 4 | 字符串反查（早） | 1330 | v7 |
| 5 | 调用图传播（深 3） | 1340 | v8 |
| 6 | vice 校验 | 1356 | **缺** |
| 7 | 序言头哈希全表恢复 | 1370 | v2（与校验同块） |
| 8 | 函数体 AOB 全表恢复 | 1427 | v3 |
| 9 | 调用者方向恢复 | 1562 | v8 内（v6 部分） |
| 10 | 段内单调配对 | 1579 | 段内配对（v3 之后） |
| 11 | 叶子 AOB 单趟 | 3280 | v4 |
| 12 | 调用图传播（深 2） | 3288 | 第二轮 |
| 13 | 字符串补漏 | 3294 | 第二轮 |
| 14 | 调用图传播（深 2） | 3302 | 第二轮 |
| 15 | vtable 定位（两轮）+ 槽回填 | 3322 | v5；第二轮排除已占用 vtable 消歧单槽候选 |
| 16 | 内容证据覆盖插值 | 3331 | 最后一步 |
| 17 | 查询期只查表 | `CorrectRva` | 无（离线只出表；AOB 只在建表期用） |

三条硬约束（都踩过）：

1. **段内配对在内容证据之后、叶子 AOB / vtable 之前**。放前面：猜出来的条目占住槽位，
   后续阶段全被 `occupied` 挡掉（GameCore 传播第 1 轮 2,708 → 4,609）。
   放最后：vtable 失去锚点，定位 4,652 → 2,830、`backfill pdata` 10,718 → 7,478，
   连带丢 3,700+ 条叶子映射。
2. **字符串（强）在 AOB（中）之前，且 AOB 不得否决唯一交集**。AOB 掩码对跳转表 / 数据引用
   会通配不全，假阴性不常见但不是罕见（`Utility.h:24` 就因一个 disp32 被误否决）。
3. **段内配对的候选还须与旧函数"被调用次数"一致**。同族模板函数字节上分不开，
   被调用次数往往不同（实测拦掉 `Types::GetHash<T>/GetName<T>` 一类错配）。

**当前离线试验分支**（`tools/matchmode.cpp`，尚未回移 loader）：
- 所有唯一锚点 conf=1，不再区分 LIS 链外。
- 早期 vice 清洗已删除。
- v6 从传播阶段拆出，挪到 AOB 恢复之后，conf=2；v8 仍留在 AOB 之前。
- 头哈希全表恢复与 v3 AOB 恢复合成一个阶段：AOB 先跑，仍未匹配的条目再走 head。
- 段内配对之后做 late aobcheck，只查 conf=2/3（按 `windowOffset` 对齐）；
  撤销后重跑一次 AOB 恢复。

因此当前离线镜像与 loader 的顺序不再一致，只用于 A/B；回移 loader 前需要重新对齐。

阶段 6（vice 校验）在当前试验分支中不存在，阶段 8（函数体 AOB）已并入上述合并恢复。

> 对齐后暴露了一个 loader 侧的问题：AOB 排在传播之后时，有三条映射会被后段的
> 位置插值占掉（`0x1AF650`、`0x1B16A0`、`0x4D0690`，各自落到同族隔壁函数）。
> 它们的 vice 关系在新位置全部成立（同族调用同一批 helper），所以 vice 校验也拦不住。
> 这是"同形函数 + 数据引用被掩码通配"的具体表现，不是镜像的口径问题。

### container.py
symdb.json ＋ PE → 运行时加载的符号库容器。子命令：
`module`（单模块 C6SD 容器）/ `pack`（多模块打包）/ `compress`（C6XC + LZMA1 信封 .xp）/ `validate`（运行时同款解析校验）/ `aob`（AOB 生成/核对）/ `build`（按配套 PE 一键重建）。
### 基线报告见 [`docs/MATCH_BASELINE.md`](../docs/MATCH_BASELINE.md)。

离线校验素材（tools/materials_old/，不入库）

离线匹配（`buildcalc match` / `container.py build` / `roundtrip.py`）依赖一套旧版映像与符号：

| 文件 | 说明 |
| --- | --- |
| `images/CivilizationVI_old.exe` | DX11 旧版，源自游戏目录的 `CivilizationVI.exe.BAK`（TDS 0x667C6FC6） |
| `images/CivilizationVI_DX12_old.exe` | DX12 旧版，源自 `Win64Steam_ori/CivilizationVI_DX12.exe`（TDS 0x667C7363） |
| `images/GameCore_old.dll` | GameCore 旧版，源自 `GameCore_XP2_FinalRelease - 副本.dll`（TDS 0x667C6F5B） |
| `idb/*.i64` | 对应 IDA 数据库，仅在需要重新导出素材时使用 |
| `*_DemangledFunctions.txt` / `*_MangledFunctions.txt` / `*_rdata.asm` / `*_FuncStrings.json` | 由 IDB 经 `export_materials.py` 导出的素材 |
| `*.symdb.json` | 素材 + 旧映像经 `gen_symdb_json.py` 生成的符号库 |

素材由 `export_materials.py`（IDA 内运行）导出，符号库由 `gen_symdb_json.py` 生成。
**注意**：IDB 的 `input path` 可能仍指向当前的 exe/dll（IDA 建库后文件被 Steam 更新），
判断配套映像要看 `.pdata` 条目数而不是路径——旧 DX11 IDB 对应 80,660 条的 `CivilizationVI.exe.BAK`，
旧 DX12 IDB 对应 81,034 条的 `Win64Steam_ori/CivilizationVI_DX12.exe`。

产物 `DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp`，由 `SymbolMatch.cpp` 加载。

**build_gate.py（Python）**：构建可复现性闸门。

```
python tools/build_gate.py            # 完整闸门（约 3 分钟）
python tools/build_gate.py --quick    # 只编译 + 哈希对拍（约 1 分钟）
```

三步，任何一步不符即退出码 1：

1. 从**当前源码**重编 `buildcalc.exe` 与 `hash_selfcheck.exe` 到临时目录；
2. 用新编的 `hash_selfcheck` 对拍构建期 `fullhash` 与运行期 `MaskedBodyHash`；
3. 用**新编的** `buildcalc` 重建整个容器，与 `DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp` 逐字节比对。

第 3 步是关键，它同时覆盖两类**静默失效**（都真实发生过）：

* 仓库里的二进制与源码不同步——`normhash_helper.exe` 曾经是过期的，
  构建出的容器基于旧代码，但校验照样通过；
* 生成链代码漂移——`import sidecar` 这类替换漏项让度量工具 ImportError，
  但构建不受影响，没人会发现。

**改动工具或容器生成逻辑后，提交前必须跑一次完整闸门。**

**hash_selfcheck.exe（C++）**：对拍「构建期」与「运行期」两份归一化哈希实现是否逐位等价。

```
tools/hash_selfcheck.exe <pe> <pairs.bin> <build_helper.exe> <fullhash_out.bin>
# pairs.bin = <I count> + count × { <I rva><I size> }
# fullhash_out.bin = buildcalc fullhash 对同一份 pairs.bin 的输出
# 退出码 0 = 全部一致；1 = 有不一致（会打印首个不符的 RVA 与两个哈希）
```

为什么要它：全函数体归一化哈希有两份**独立手写**的实现——构建期是
`buildcalc fullhash`（sidecar 用它写进容器 `fullHash` 字段），运行期是
`DllLoaderRuntime/NormHash.cpp` 的 `MaskedBodyHash`。两者不是同一份源码编译出来的，
规则一旦漂移，运行时算出的值与容器里存的**永不相等**，候选并列裁决会静默失效
（不错配，但功能等于没装），而且没有任何日志。

历史：首次对拍 500 个函数有 26 个不符（5.2%），查出两处规则不一致（尾部处理、
SIB 绝对寻址），对齐后 0/500；AOB 窗口改成「整条舍弃半条指令」后再次对拍 0/600、
固化后 0/800。**只要任一侧改了掩码或归一化规则，必须重跑。**

构建：`tools/hash_selfcheck_build.bat`（cl /O2 + NormHash.cpp + hde64.c）。

**buildcalc.exe（C++）**：把构建里最贵的三段搬到 HDE64 上，四个子命令：

| 子命令 | 输入 | 输出 | 用途 |
|---|---|---|---|
| `vices` | `<I count>` + n×`<I rva><I size>` | n×`<I n><II>...` | 每函数的直接 call 列表 |
| `uniqlen` | 同上 | n×`<B>` | 最短唯一前缀长度 |
| `aob` | `<I count>` + n×`<I rva><I ln><I funcEnd>` | n×`<I n>+body[n]+mask[n]` | AOB 的 body+mask |
| `window` | `<I count>` + n×`<I rva><I size><I uniqLen>` | n×`<H>` | 滑窗偏移 |

掩码规则与 `aobgen.instruction_mask` 一一对应，但用 HDE64 解码。**capstone 在带 66 操作数前缀
的指令上会把 disp32 误报成 `disp_size=2`**（例：`66 89 84 2b d8 31 2f 02` → `mov word ptr
[rbx+rbp+0x22f31d8], ax`），导致 `enc.disp_size == 4` 的分支不触发，36MB 的绝对地址被当成
必配位保留。HDE64 按 ModRM 的 mod 位判断，不受影响。

`aobgen.py` 现在默认走这个 helper（`mask_via_helper`），helper 缺失时回退 capstone。
实测：1500 个随机函数两套掩码完全一致；40 个站点 A/B 生成结果完全一致；差异只出现在
上述 66 前缀指令上（那一类 HDE 是对的）。

**switch 的两级分派表**：编译器会把 switch 写成
`movzx r32, byte [imageBase+index+disp1]` + `mov r32,[imageBase+index*4+disp2]`
+ `add r32,imageBase; jmp r32`。`disp2` 的表项是代码 RVA，能靠
`LooksLikeRvaTable` 自证；`disp1` 的表项是 case 的字节偏移，不能自证，必须
结合后续的 RVA 表访问一起识别。**另外 AOB 只存前 64 字节，第二条表访问常常
正好在窗口外（如 A0 的 `sub_140A0BA20`），所以检测必须用完整 .text 扫描，
不能只看 AOB 窗口。** C++ `buildcalc.cpp` 与 `aobgen.py` 已同步该规则；
否则这类函数会被误判为 AOB 冲突。

**容器格式 v3（滑窗）**：AOB 条目在 `<I packed>` 之后多了 `<H windowOffset>`
（窗口相对函数起点的偏移，0 = 就在函数头）。生成端只对「函数头 64 字节不唯一、长度 96~640 字节」的函数
沿指令边界找唯一窗口，三模块实测 786 / 792 / 616 个函数用上。运行时把候选函数起点加上同一偏移去比对，
命中即定身份——不需要「减偏移再猜起点」。相关位置：sidecar 的 run_aob / compute_window_offsets / validate，
以及 SymbolMatch.cpp 的 AobInfo::windowOffset / VerifyMappedByAob。

**性能坑：np.searchsorted 必须传 numpy 标量**。传 Python int 会退回慢速比较路径（实测 30ms/次 vs 0.000ms/次），
窗口搜索曾经把 95% 的时间耗在这上面，整个构建要 45 分钟。用 np.uint64(int.from_bytes(...)) 或
np.frombuffer(seed, dtype=np.uint64)[0]。

**vices / 窗口搜索的 E8 预筛**：先用 body.find 找 0xE8，没有就整段跳过；有就只解到 rfind+16
（指令最长 15 字节）。全函数体扫描下这是主要的省时间点。

**构建顺序（容易踩）**：容器 `DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp` 由 `Sidecar.rc` 以 `RCDATA 102` **编译进 DLL**。改了 container.py / aobgen.py 之后必须先重建容器、再编译 DLL，
否则 DLL 里嵌的还是旧容器（改了 mask 规则却看不到效果）：

```
python tools/container.py build --dx11-json ... --dx11-exe ...
       --dx12-json ... --dx12-exe ... --gamecore-json ... --gamecore-dll ...
       --out DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp --normhash tools/buildcalc.exe
msbuild DllLoaderRuntime/DllLoaderRuntime.vcxproj /p:Configuration=Release /p:Platform=x64
```

**AOB 条目带 uniqLen**：每个函数的 AOB 记录是 `<I packed> + body + mask`，`packed` 低 24 位是长度、高 8 位是该函数「最短唯一前缀」长度（上限 64，0 = 扩到上限仍不唯一）。生成时对 `.text` 建 8 字节窗口索引来算，成本 O(n log n)；加载端用它做映射的字节确认窗口（取 min(uniqLen, 12)，因为 uniqLen 中位 22，直接用会把跨版本中段的正常改动误判成不匹配）。容器格式与不变式见脚本顶部文档及 docs/ARCHITECTURE.md §7.2/§7.6。

**AOB 多命中的处理**：本工具只把主 AOB 扩到唯一，扩不满就报告命中表——**不给出"升序第几个"（index）**，那个位置在游戏重排后会失效。真正的消歧在加载期做，`HookInfo` 只有两个通用判据：
- `targetAob`（单条）：命中处是**引用目标的那条指令**（`lea`/`call` 带 `xx disp32` 槽，语法同 `ResolveDataByAob`），解出 disp32 才得到函数地址；与 `aob` 并存时优先。
- `strings`（数组）：候选按**它自己的当前 RVA** 查符号库里该函数引用的字符串（调用方保证该 RVA 与符号库对齐，Loader 不做 old→new 映射），与这组字符串取交集最多者胜出。数据来自容器新增的 `strtab` / `strrefs` 段（见 `gen_symdb_json --strings`）。
- `vices`（数组）：每条 `{callIndex, calleeAob}` 约束「候选函数体内第 callIndex 条**直接 call rel32（E8）**的目标必须匹配 calleeAob」。`callIndex` 只是提示——未命中时会在同一窗口内扫全部 call，任一目标匹配即算满足（编译优化让序号漂移，但"调用了谁"不变）。
  - 边界**不用 `.pdata`**：x64 的 .pdata 只收录需要 unwind 的函数，叶子函数可以没有条目。窗口取候选起 512 字节，遇连续 `CC`（int3）填充即止。
  - 只认 `E8`；`FF 15`（间接 call）与 `lea` 不参与。
- **"只差一个全局地址"这类特例自己实现**（如 GetRuleSet：靠注册点的 `lea` 字符串锚定全局再回筛候选），写在 `LoaderHooks.cpp` 的专用函数里，不扩 `HookInfo`。

vice 的主/callee AOB 是纯模式（不需要 `|` 分段槽）。全程 AOB + 运行时读字节，不依赖 RVA/符号库。

**区间填充：按键单调配对，不用线性摊派**：
早先用 `nA + (nB-nA)*dd//span` 线性估算，再用「落点的 size+unwind 要相等」守卫。
问题出在区间内**删/增了一个函数**时：跨度差会被平均摊到整段，后半个区间整体漂一位，
落点大小恰好对得上的条目被接受（错），对不上的被丢弃（本来是对的）。DX11 实测有一对孪生函数
因此一个丢失、另一个顶到对方的新位置。

改成按 key 顺序单调配对：两张 .pdata 表同序，删掉一个只让后面整体前移一位，不会整段漂。
DX11 实测映射 44,674 → 45,911，经函数头 12 字节验证通过 41,049 → 42,159，
**验证不符 12 → 6**——多认了函数，又少认错了。

**顺序推出的映射是候选，不是结论**：锚点只覆盖 31%（key 在新表唯一的条目），其余靠区间顺序配对推出来。
链器重排、函数合并拆分、孪生对调都会让顺序失准，而配错的形状看上去完全合法（size+unwind 照样相等）。

`--strict` 把两者分开：锚点确定的直接采用；顺序推出的必须过内容确认——旧函数头 32 字节
（掩码）必须在新地址原样存在，不过再试滑窗唯一窗口，仍不过就按未匹配处理（fail-closed）。
实测失败率 0.21%（DX11 98/45,803）与 0.25%（DX12 117/46,047），代价 −0.10~0.11pp。
说明顺序先验在这三个构建上基本都被内容佐证；但孪生函数（头字节完全相同）这类检查看不见，
仍要靠滑窗的唯一窗口去分，分不出来就留空。

**滑窗补救（`buildcalc window` + `container.py` 的 `windowOffset`，现行默认开）**：AOB 只取函数头 `min(len, 64)` 字节，同构函数（模板实例、孪生 getter）
的差异常在函数中段，头部窗口天然抓不到。该阶段从函数内的每个指令边界起取 64 字节窗口，
唯一命中后由 `hit - offset` 回推函数起点，再过四道闸：起点必须是新映像 `.pdata`
起点、或前两字节为 `CC`/`90`（叶子）；该起点未被占用；旧映像里同一窗口也唯一（fail-closed）；
「被占用」本身也要过函数头字节确认（与运行时 `CorrectRva` 同口径），
否则一条错映射会挡住本可救回的函数；占用冲突时再核实占用者——若占用者自己的判别窗口指向别处，说明占用来自错误猜测，
接受本函数并把占位者挪回真位。

实测 DX11：唯一定位 1,183 个、接受 1,070（pdata 406 / 填充 664），其中「改派占用者」18 例。
触发这类对调的典型是孪生函数：`size + unwind` 完全相同、旧新表里都相邻，
锚点阶段因「新表里不唯一」直接放弃，位置由插值给出，于是两者位次对调。

### buildcalc.exe
计算函数入口的**归一化头哈希（normHeadHash）**，`container.py module` 的必填依赖（`--normhash`）。
运行时做跨版本矫正/磁盘缓存校验时，必须拿新映像同位置头字节核对该哈希，不符即判缓存失效。**仍在用，非废弃。**

### aobgen.py
**现状：AOB 只用于数据。** 函数定位（hook 目标、调用绑定）已内化为 RVA/符号解析，
不再写函数 AOB（见 AGENTS §三、`LoaderCore.h` 的「没有 AOB 兜底」）。

子命令：`data`（**主力**：全局变量引用处 + 现算 disp32）/ `check`（唯一性与跨版本核对）/
`decode`（反汇编排查）/ `site`、`vice`（仅排查参考，不写进代码）。

```bash
# 主力用法：全局变量的 AOB
python tools/aobgen.py data --exe CivilizationVI.exe --slot kFoo=0x1A2B3C0 --emit-cpp

# 核对唯一性与跨变体位移
python tools/aobgen.py check --exe 旧.exe --cross 新.exe --aob "48 8D 0D ?? ?? ?? ??"
```

`data` 的 `--slot NAME=RVA` 里 RVA 是**全局变量地址**：它在 `.text` 里找引用该地址的指令
（优先 `lea`，`--no-lea` 可关），disp32 通配、运行时由命中处的 disp32 现算地址；
唯一性不足时用 `--prepend` 向前补指令，**不要用 `--index`**（版本重排后必然指错）。

**掩码走内嵌 HDE64（单文件运行）。** `aobgen.py` 已内联 HDE64（`third_party/hde/hde64.c` 的
逐语句 Python 移植 + 同一份 529 字节表），不再调用 `buildcalc.exe`、也不再需要 capstone。
会把 disp32 误报成 `disp_size=2`（例：`66 89 84 2b d8 31 2f 02`），于是 36MB 级绝对地址
被当必配字节保留，AOB 换版本即失效。内嵌移植与 `buildcalc.exe aob` 逐函数对拍过 3,000 个函数，掩码完全一致。

**函数边界要折叠 CHAININFO。** `.pdata` 会把大函数切成多段（chained unwind），
直接用原始条目会让「分支目标在函数内」「跳转表项在函数内」这两条判据误判：
同函数内的跳转被当成跳出函数（判别力下降）、合法表项被判越界（漏通配）。
`PEImage.pdata_folded()` 顺 `UNWIND_INFO` 的 CHAININFO 归并，GameCore 实测 59,083 → 32,082 条。

**叶子函数没有 `.pdata` 边界，用 `_infer_leaf_end()` 推断。** 顺序解码到终止指令
（ret/jmp/ud2/int3），若后面紧跟填充、跳转表 RVA 或下一个函数起点即停，上限取下一个
`.pdata` 起点。不推断的话 `funcEnd = 0`，所有相对分支都会被通配，AOB 判别力大减。
对 4,000 个叶子符号抽样：与 IDA 的 `size` 精确一致 97.0%、误差 ≤16 字节 99.1%。
容器生成不走这条（它直接用 symdb JSON 里 IDA 导出的 `size`）。


### lzma_selftest.c
### lzma_selftest.c
用运行时同款解码器独立验证「资源 → C6XC 信封 → LZMA1 → 容器」链路。需 vcvars64 后 `cl` 编译（见文件头）。

## 三、CLI 符号查询产线（rva_to_symbol）

### gen_rva_map.py
三份 symdb.json → `rva_to_symbol/data/rva_map.{dx11,dx12,gamecore}.z`（zlib level 9）。把每函数 strRefs 解析成实际字符串存入内嵌表（`strings` 字段）供 CLI 显示/反查。改了 symdb 后必须重跑。
```bash
python tools/gen_rva_map.py          # 生成三个
python tools/gen_rva_map.py --check  # 只核对是否过期
```

> **素材已知错误**：旧版 IDB 把 `GameEffects::Requirements` 里两个同形函数标反了——
> `0x96E970` 实际是 `UnitEmbarked::OnUnitMoved`，`0x96EB30` 是 `PlotAdjacentUnitTypeMatches::OnUnitMoved`。
> `materials_old/GameCore_old.symdb.json` 已就地改正；**若从 IDB 重新导出素材，必须重新检查这两条**，
> 否则容器里的符号名会指向隔壁函数（名字解析成功、地址却是错的，运行期 fail-closed 拦不住）。

### gen_matched.py
`buildcalc match --dump` 产出的映射 TSV → `rva_to_symbol/data/matched.{dx11,dx12,gamecore}.z`（升序 u32 + zlib）。

TSV 列：`image\told_rva\tnew_rva\tconf`。`conf` 是匹配阶段的置信度（1=强：字符串/调用关系/唯一锚点并过头哈希；
2=中：64 字节 AOB、传播、头哈希全表恢复；3=低：LIS 段内单调配对）。排查错配时先看这一列——
低置信度条目出问题时不带坏了强证据链。
用来给 CLI 判断「这个 RVA 在那一轮旧→新匹配里对上了没有」。改了匹配逻辑或换了版本素材后要重跑。
```bash
# 先在三个模块上各跑一次 match --dump（见 MATCH_BASELINE.md §九）
python tools/gen_matched.py          # 生成三个
python tools/gen_matched.py --check  # 只核对是否过期
```

### rva_to_symbol.exe / rva_to_symbol/（Rust 工程）
命令行 RVA↔符号互查＋函数引用字符串显示/反查。符号表与「已匹配集合」编译期 `include_bytes!` 内嵌（单 exe，无 sidecar）。

查询一个**函数** RVA 时，如果它不在「旧版→当前版」的匹配表里，会多打一行提示：

```
  NOTE: this RVA is not in the old -> current match table;
  the function may fail to resolve after a game update.
  This is derived from matching data between two specific builds, not a general claim.
```

它只表示「那一轮匹配没对上」，不代表函数被删了；换一套素材结论就会变，所以文案里写明仅供参考。
正向输出含 `strings` 字段（函数引用的字符串列表，`--strings` 可只输出它）；`string <TEXT>` 模式按子串（大小写敏感）反查引用该串的函数。
重建：`tools/rva_to_symbol/build.bat`（gen_rva_map → gen_matched → cargo build --release → 拷贝 exe）。
**该 bat 必须是纯 ASCII**：cmd 按 GBK 逐行解析，混入 UTF-8 中文会把注释拆成命令（实测报
`'es' 不是内部或外部命令`、`cargo: no such command: not`）。注释一律写英文。
gen_matched 在缺少 `_tmp/map_*.tsv` 时只警告跳过（已匹配集合保持上次内容，符号查询不受影响）；
要更新「跨版本失效」提示，先跑三份 `buildcalc match --dump`。
```bash
tools/rva_to_symbol.exe -gamecore 0x943150
tools/rva_to_symbol.exe -dx11 symbol "?DestroyControl@ControlBase@ForgeUI@@UEAAXXZ"
tools/rva_to_symbol.exe -dx11 string DllCreateGameContext   # 字符串反查 -> 0xF7B10 LoadDLL
tools/rva_to_symbol.exe -dx11 --strings 0xF7B10             # 只看引用串
tools/rva_to_symbol.exe -gamecore check 0x943150:?AddModifierDefinition@...
tools/rva_to_symbol.exe --list
```
**写进代码的符号名/RVA 必须经此工具＋IDA 双核对**（AGENTS.md §一/§二）。

## 四、SDK 绑定生成

### gen_sdk.py
整合工具链（原 map_symbols/map_index/gen_api/coverage/gap/gen_bind/gen_header 七合一）。
从编译器 `.map`（签名权威，旧版 RVA）＋ symdb 覆盖度，半自动生成 Civ6SDK 绑定。子命令：
`symbols`（解析 map）/ `index`（按类归组→idx.json）/ `api`（成员函数表）/ `coverage`（symdb 覆盖率）/ `gap`（未绑定候选类）/ `bind`（绑定数据+.json 侧车）/ `header`（可读头片段）。
```bash
python tools/gen_sdk.py index
python tools/gen_sdk.py coverage --class "GameEffects::ModifierSystem" --all
python tools/gen_sdk.py bind --class "GameEffects::ModifierSystem" --out bind.json
```
`--map`/`--idx` 为各子命令可选参数。map 是旧版产物，RVA 须经 rva_to_symbol 矫正后才能写进代码。

## 五、跨版本迁移

### gen_proxy_exports.py（gitignore）
为 Civ6DllLoader 冒充的 Windows DLL 生成转发导出 `.cpp`：自解析 PE 导出表、**强制复刻真 DLL 序号**，输出 `/EXPORT` 链接指令。
```bash
python tools/gen_proxy_exports.py C:\Windows\System32\winmm.dll -o DllLoaderRuntime\ProxyExports.cpp
```

## 辅助

### demumble.exe
mangled 名 → demangled（gen_symdb_json / gen_sdk 等调用）。

## 数据文件（非工具）

| 文件 | 说明 |
| --- | --- |
| `CivilizationVI.symdb.json` / `CivilizationVI_DX12.symdb.json` / `GameCore.symdb.json` | 当前版本符号库，构建输入 |
| `*_OldVersion.json` | 旧版快照，仅供跨版本比对/回归定位，**不参与构建** |
