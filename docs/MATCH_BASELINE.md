# 跨版本符号匹配：基线与结论

本文件记录 loader `SymbolMatch` 的跨版本匹配能力**当前实测基线**，以及"还剩哪些
没匹配、它们是什么、值不值得继续"的结论。数据由 `buildcalc match`（与运行时同源）复刻得出，可用同一套素材随时复现。

## 一、为什么需要这份基线

改匹配逻辑时最容易犯的错是"加了判据但没验证"。这份基线给出：

- 每条判据**单独**贡献多少
- 未覆盖函数的**性质**（是业务函数还是编译器产物）
- 插件**实际**成功率（不是全局匹配率）

## 二、测试素材

```
tools/materials_old/            （已 gitignore，约 1.7 GB）
├── images/                     三个旧版映像
│   ├── CivilizationVI_old.exe          DX11     TDS 0x667C6FC6
│   ├── CivilizationVI_DX12_old.exe     DX12     TDS 0x667C7363
│   └── GameCore_old.dll                GameCore TDS 0x667C6F5B
├── idb/*.i64                   对应 IDA 数据库（重新导出素材时用）
├── *_DemangledFunctions.txt    IDA 导出的函数表
├── *_MangledFunctions.txt
├── *_rdata.asm
├── *_FuncStrings.json
└── *.symdb.json                素材 + 旧映像生成的旧版符号库
```

**判断 IDB 配套映像看 `.pdata` 条目数，不要看 IDB 的 input path。**
IDA 建库后 Steam 会替换 exe，但 IDB 里记录的路径不变：

| 模块 | IDB 的 pdata | 配套映像 | 该映像的 pdata | 命中率 |
| --- | --- | --- | --- | --- |
| DX11 | 80,896 | `Win64Steam/CivilizationVI.exe.BAK` | 80,660 | 77.1% |
| DX12 | 81,237 | `Win64Steam_ori/CivilizationVI_DX12.exe` | 81,034 | 77.2% |
| GameCore | 59,083 | `GameCore_XP2_FinalRelease - 副本.dll` | 59,083 | 73.3% |

（差几百条是 IDA 分段与 PE 的差异，属正常。用错映像时命中率会掉到 11% 左右。）

## 三、匹配流水线与各阶段贡献

现行顺序（`DllLoaderRuntime/SymbolMatch.cpp`：`AlignTables` → `BuildNewTable`）：

| # | 阶段 | 位置 | 说明 |
| --- | --- | --- | --- |
| 1 | 快路径恒等 | `BuildNewTable` | `SizeOfImage` + `TimeDateStamp` 相同（或整表签名逐项一致）直接恒等 |
| 2 | pdata 锚点 + 区间划分 | `AlignTables` | `size + unwind_hash` 全局唯一；首尾与区间只用来划分配对区间，本身不当证据 |
| 3 | 序言头哈希校验 | 1298 | 撤销头字节与 `normHeadHash` 不符的映射 |
| 4 | **字符串反查（早）** | 1330 | 交集唯一直接采纳；**AOB 不否决它**；pdata 与叶子同权 |
| 5 | **调用图传播（深 3）** | 1340 | 宿主的第 N 条 call/lea 在新侧指向谁，需过 AOB；递归只进 pdata 目标 |
| 6 | 已有映射字节校验 | 1396 | 撤销与容器指纹不符的映射（`aob-check`） |
| 7 | vice 校验 | 1356 | 撤销 `conf >= 2` 且 call 关系站不住的映射 |
| 8 | 序言头哈希全表恢复 | 1370 | 在整张新表里找唯一未占用的头匹配 |
| 9 | 函数体 AOB 全表恢复 | 1427 | 同上，按 body+mask；**种子续比必须两边都 +`8`** |
| 10 | 叶子 AOB 单趟 | 3280 | 全 `.text` 滑窗 |
| 11 | 调用图传播（深 2） | 3288 | |
| 12 | **字符串补漏** | 3294 | 槽位占用变化后，原先多候选的交集可能收敛到唯一 |
| 13 | 调用图传播（深 2） | 3302 | |
| 14 | **段内单调配对** | 1579 | 位置插值；只填到此仍空着的槽位；候选还须与旧函数的**被调用次数**一致 |
| 15 | **被调集合裁决** | 3540 | AOB 多候选时，用"旧函数调用了谁"挑唯一；0 个或 ≥2 个有交集则放弃 |
| 16 | vtable 定位（两轮）+ 槽回填 | 3322 | 单槽只认 `conf <= 2`；第二轮用“候选 − 已占用 vtable”消歧；回填逐槽验指纹 |
| 17 | **唯一性收口** | 3645 | 一个新函数只能被一个旧函数占用；按 conf → 被调集合裁决，判不出来全撤；`leafMap` 与 `mapping` 去重 |
| 18 | **内容证据覆盖插值** | 3656 | 同一旧 RVA 同时在 `mapping`（插值）与 `leafMap` 时取后者 |
| 19 | 查询期只查表 | `CorrectRva` | 不校验 AOB；AOB 只在建表期使用 |

**顺序的三条硬约束**（每条都是踩过的坑）：

1. **段内配对必须在内容证据之后、叶子 AOB / vtable 之前**。
   - 放在内容证据之前：按位次猜出的条目占住槽位，后面的头哈希 / AOB / 传播 / 字符串
     全被 `occupied` 挡掉（GameCore 传播第 1 轮 2,708 vs 4,609）。
   - 放到 vtable 之后：vtable 失去"已映射 pdata 槽"锚点，定位 4,652 → 2,830，
     `backfill pdata` 10,718 → 7,478，连带丢掉 3,700+ 条叶子映射。
2. **字符串（强）必须排在 AOB（中）之前，且 AOB 不得否决它**。
   字符串交集唯一是强证据；AOB 掩码对跳转表 / 数据引用会通配不全，假阴性不罕见
   （`Utility.h:24` 就是这样被误否决的：唯一正确候选只因一个 disp32 字节不同被丢弃）。
3. **证据强度决定优先级，不决定谁先占位**：强证据先落子，弱证据只在剩下的槽位里挑，
   最后一步再让强证据覆盖弱证据（第 16 步）。

**vice 相关阶段（4 / 7 / 9 / 11）曾长期空转**：`ParseModuleData` 把 `viceData`/`aobOrder`
move 进 `ContextState` 后，`BuildNewTable` 从未搬回全局，四个阶段拿到的都是空数组。
另外 `VerifyVices` 里用 `base` 命名了 `viceData` 的下标，**遮蔽了外层的映像基址**，
导致 `FindNthCallIn` 收到的 `textVa` 是下标而不是指针——修好遮蔽之前，一启用 vice 就撤掉
41,126 / 46,821（88%），matched 从 46,119 塌到 3,792。修好后只撤 596，与离线复刻的 625 同量级。

现行实盘（旧容器 + 旧映像 -> 线上新映像，三个模块）：

| 模块 | pdata | 叶子 | 合计 |
| --- | --- | --- | --- |
| DX11 | 46,382 / 46,814（99.08%） | 11,173 / 13,885（80.47%） | **94.82%** |
| DX12 | 46,789 / 47,048（99.45%） | 11,069 / 13,873（79.79%） | **94.97%** |
| GameCore | 32,034 / 32,078（99.86%） | 7,834 / 11,695（66.99%） | **91.08%** |

> **这组数字不可复现，不要再拿它当回归目标。**
>
> 分母 46,814 与当前新映像对不上：`SymbolMatch` 打印折叠前 46,822 条，容器里存折叠后
> 46,821 条，本表记的却是 46,814。三个数互不相等，说明造这组数字时的输入与现在不是
> 同一份（映像或容器版本不同）。
>
> 判定方式（2026-12-03 实测）：把源码整体退回本表作者所在的提交 `a05c332`，用当前
> 输入（`tools/materials_old` 建的旧容器 + 当前 exe）重跑，得到
>
>     [02:06:09] SymbolMatch: table ready old=46821 new=46822 matched=45974 took=28309.4 ms
>     [02:06:09] SymbolMatch: flat map ready entries=57991 (pdata 46821 + leaf 12419)
>
> 即 **45,974 / 叶子 12,419**，与当前实现逐字相同。同一份代码、同一份输入出同一个结果，
> 所以差异不在实现，在本表的输入。

## 当前输入下的实盘基准（2026-12-03）

> 采集于 loader 1.5.3。1.5.4 修正了五处匹配判据（caller-side 尺寸门等），下表数字**尚未按 1.5.4 重测**。

旧容器 + 当前 exe（DX11 0x36D2000/0x6AF3BD12、DX12 0xFE23000/0x6AF3D91D、
GameCore 0xC60000/0x6AF3BCB5），loader 1.5.3，三个映像一次建完：

| 模块 | pdata | 叶子 | 冷启动 | 热启动（缓存 v4） |
| --- | --- | --- | --- | --- |
| DX11 | 45,974 / 46,821（98.19%） | 12,419 / 13,885（89.44%） | 19.5 s | 82 ms |
| DX12 | 46,392 / 47,054（98.59%） | 12,313 / 13,873（88.76%） | 22.7 s | 75 ms |
| GameCore | 31,587 / 32,082（98.46%） | 12,730 / 11,695（108.8%） | 4.2 s | 51 ms |

> GameCore 的叶子率超过 100%，是因为分母取自容器里「kind==Function 且不在 pdata 起点」
> 的符号数，而 vtable 回填会把槽里的指针也算进来，两者集合有交叠。这个分母只适合做
> 横向对比，不是严格口径。

> 同版本（当前容器）走恒等：三个映像各 64 / 64 / 38 ms，matched = 全表条数。


GameCore 各阶段（离线镜像日志）：

| 阶段 | 数量 |
| --- | --- |
| 锚点 | 9,750 |
| 字符串反查（早） | 1,684 |
| 传播第 1 轮 | +2,708 |
| 已有映射字节校验撤销 | 1,150 |
| vice 撤销 | 4 |
| 函数体 AOB | 9,721 |
| 叶子 AOB 单趟 | 974 |
| 段内配对补充 | ~9,400 |
| 被调集合裁决 | 203（多解放弃 48） |
| 唯一性收口 | 重复槽 40~42 条被撤 |
| **pdata 匹配** | **32,034 / 32,078（99.86%）** |

### 两个实现约定（踩过的坑）

**AOB 种子续比必须两边都 +8。** 扫描用种子命中位置 `p` 建索引，续比时应当拿
`p+8` 去比 `body[seedStart+8..)`；旧实现 img 侧漏了 `+8`，只要必配段超过 8 字节
就必然失败，这些条目被判"无命中"。修前 `leaf-AOB recovered` 159，修后 974；
DX11 叶子 70.80% → 80.47%，DX12 69.79% → 79.79%，GameCore 62.47% → 66.99%。

**call 枚举必须逐条解码（HDE），两端同口径。** 容器构建期用 hde64 解码并给
call 计数（1 起），运行时若按字节找 `0xE8`，会把 `lea` 的 disp32 里那个字节
也算成一条 call，序号从这里整体错位（实测 `operator<<` 被推成 `operator>>`）。
镜像与 loader 都已改成 HDE。

> 复现方式：`buildcalc match <旧映像> <新映像> <旧容器.xp> [imageId]`（与运行时同源、
> 逐阶段数字对齐）。

### 一处口径不一致（已修正）

早期基线只对**非 `pdata` 的叶子**跑 AOB，而加载器的 `BuildLeafMap` 早就不再
按"是否在 `pdata` 内"过滤（`SymbolMatch.cpp` 里那段注释写明：pdata 内同样有大量
符号函数在 AlignTables 后仍未匹配，DX11 实测 2,371 个、中位 131 字节）。
两边口径不一致，导致旧基线低估了 **0.2 ~ 1.9 个百分点**。

离线脚本现已对齐该口径，并复刻了 vtable 槽位反推和两轮定位（第二轮排除已占用 vtable，解决单槽双候选）。

vtable 定位的形态分布值得记一笔：96% 靠**单个 pdata 槽函数**就够
（GameCore 4,511 / DX11 1,366 / DX12 1,363），需要拼接连续槽序列的只有个位数。
所以"槽函数必须连续"在实践中几乎不构成限制。

## 四、未匹配函数是什么

### GameCore（3,861 个未匹配）

> 本节分类是 8,311 那版统计的，比例仍可参考；数量已随流水线改进降到 3,861
> （pdata 44 条 + 叶子 3,817 条）。

| 类别 | 数量 | 占比 |
| --- | --- | --- |
| `std::` 模板实例 | 4,073 | 49.0% |
| `dynamic initializer` | 1,336 | 16.1% |
| `GameCore::` 具名函数 | 1,003 | 12.1% |
| (全局) | 441 | 5.3% |
| 无名 `sub_` | 439 | 5.3% |
| `FAutoVariable<...>` | 360 | 4.3% |
| thunk | 165 | 2.0% |

尺寸：≤16 字节 5,500（66%）、16-31 2,086、32-63 430、≥64 295。

**剩余未匹配的主因已不是"没证据"，而是"证据不唯一"**：现行未匹配叶子里 100% 都有
AOB 指纹，抽样 400 条里 168 条命中 >5 处（同形小函数），7 条 2~5 处，其余是
种子太短无法索引。

### DX11（10,413 个未匹配）

| 类别 | 数量 |
| --- | --- |
| 无名 `sub_` | 4,104 |
| (全局) | 1,100 |
| Reflection | 1,054 |
| ForgeUI | 720 |
| atexit destructor | 587 |
| std | 383 |

其中 ≥64 字节且非编译器产物 = **917 个**，按前缀：ForgeUI 163、TextureLib 143、
Reflection 130、Lua 82、AssetObjects 59、Types 44。

**这 917 个里 99.7% 在新表有同 size 的 pdata 条目**——函数还在、长度没变，只是
AOB 同构（同一模板的不同 T 生成逐字节相同的代码）。

### DX12（11,313 个未匹配）

**92.3% 是无名 `sub_`（10,444 个）** —— 这是 DX12 旧 IDB 分析不完整导致的，
不是匹配问题。DX12 的匹配率数字因此失真。

> 上面 DX11 / DX12 两节的绝对数是改进前的统计。现行未匹配数：DX11 4,488
> （pdata 432 + 叶子 4,056），DX12 4,063（pdata 259 + 叶子 3,804）。

## 五、为什么同构模板无法区分

以 `GameEffects` 的 `EffectFactory<T>::GetTypeName()` 为例：

```
1,181 个实例，机器码全是  48 8D 05 ?? ?? ?? ?? C3   （lea rax,[字符串]; ret）
区别只在 lea 指向的字符串
```

7,782 个 `GameEffects` 函数最终只对应 **2,571 种字节模式**，最大一组 1,221 个
函数**逐字节相同**。

这不是"没找到判据"，是模板参数只影响数据、不影响代码 —— 实例之间**没有代码差异**。

同理，`std::_Hash<T>`、`Types::Vector<T>` 这类容器的不同 T 实例也是如此。

## 六、判据收益总表（逐个实测）

对未匹配函数逐条测（数值顺序为 GameCore / DX11 / DX12）：

| 判据 | 唯一命中（GC / DX11 / DX12） | 说明 |
| --- | --- | --- |
| AOB 唯一前缀 · 非 pdata 叶子 | 2,262 / 4,829 / 4,788 | 主力 |
| AOB 唯一前缀 · pdata 内未匹配 | 92 / 957 / 1,224 | 曾因离线脚本只跑叶子而漏计 |
| 字符串宿主交集 + AOB 确认 | 1,333 / 290 / 300 | 短函数切不出 8 字节种子时用；见下节的三个坑 |
| 多级 callee 交集 | 65 / 299 / 379 | 第 2 轮骤降，第 4 轮归零 |
| 助记符序列 | 447 | 同模式太多 |
| 常量集合 | 101 | 区分度不足 |
| 导入引用反查 | 127 | 92% 的函数不直接调导入 |
| 完整函数体哈希 | ~500 | 依赖准确边界，pdata 边界不可靠 |
| 序言头哈希全表 | 134 | 2,236 多候选（同序言函数太多） |
| 全局引用传播 | 20 | 全局被大量共享，4,030 多候选 |

**组合不会简单相加**：实测 C+F+E+A 组合 = 1,096，比单条相加（1,196）少 100
（判据重叠）。级联增益确实存在但很小 —— 多级 callee 的轮次是
DX11 261→36→2→0、DX12 328→49→2→0、GameCore 65→0，第 3 轮后归零。

### 字符串判据的三个坑（都已修）

以 GameEffects::Effects::AdjustPlayerEmergencyFavorModifier::Initialize（538 字节）为例，
它引用三条字符串 Member / Target / Amount，三条全被挡在门外：

| 坑 | 现象 | 修法 |
| --- | --- | --- |
| 长度门槛写死 8 | 三条都只有 6 字符，符号侧一条可用字符串都没有 | 改成 kMinStrLen（取 3；符号数据本身最短就是 5，所以 3 与 5 等价） |
| 宿主起点用 .pdata 分块 | 站点 0x888152 落在分块 0x888112，不是函数主入口 0x888100 | 沿 UNW_FLAG_CHAININFO 回溯主入口（**不要**用分块起点） |
| 多条字符串取并集 | Target/Amount 是通用名，被几百个函数引用；并集后 7 个站点都能通过 AOB 验证 → 判多候选 | 改成宿主集合求**交集**，AOB 降为"确认"而非主判据 |

三项都修后它被唯一解出（0x888100，字节验证通过，call[0] 指向 Promotion 的 getter）。
离线实测三个模块的字符串段：GameCore +1,333、DX11 +290、DX12 +300。

### 两条已否决的路线（全局变量定位）

| 路线 | 结果 | 原因 |
| --- | --- | --- |
| 全局内容反查 | **0** | 被叶子引用的全局 92.6% 存的是**重定位后的绝对指针**（0x180AA39C0 → 0x180AA3A50），版本一动内容就变；1,876 个单引用全局里只有 163 个内容能在新 .data 找到，唯一命中 17 个，字节验证 0 个 |
| 全局引用点 AOB | **47（+0.11%）** | 掩掉 disp32 后窗口变成通用代码，2,446 个全局构造 3,839 个窗口，新映像唯一命中只有 500 个（13%），其中验字节通过 91 个，剔除叶子 AOB 本就能匹配的之后净增 47 |

结论：全局变量跨版本只能靠**名字**，而名字只在当前构建的 PDB 里（GameCore 3,703 个
数据符号），老构建的 IDB 只有 267 个。所以这条路没有跨版本可行性。

### 已否决的路线：callee translation（被调目标翻译）

思路：把旧函数的每条 call 目标按映射翻译成新地址，和候选函数的实际 call 集合比对，
用来判定/纠正映射。实测三个实验，结论是**只能当弱验证，不能当判据**。

**实验一：翻译后的命中率**（conf3 抽样 800）

| 结果 | 数量 | 占比 |
| --- | --- | --- |
| 有被调且能翻译 | 774 | 96.8% |
| 交集 ≥1（至少命中一个） | 690 | 89.1% |
| 交集 = 0 | 84 | 10.9% |

交集为 0 的抽查 3 条，两边名字完全一致（`FUN_18082c5d0`、`~PlayerWallThreshold` 等）——
空集来自被调本身没被映射（lambda、析构）或已被内联，不是映射错。

**实验二：用被调反查候选**（200 抽样）

| 结果 | 数量 |
| --- | --- |
| 无被调/未映射 | 7 |
| 交集为空 | 141（70.5%） |
| 多候选 | 32 |
| 唯一候选 | 20（全部与现有映射一致） |

70.5% 找不到任何同时调用这些目标的函数——内联/重排让 call 关系在新版里消失。
作为独立定位手段无效，但也**不会引入新错误**（唯一的 20 条全部与现状一致）。

**实验三：给 roundtrip 报出的 8 条矛盾打分**

8 条**全部打平**：

| 旧 A | 新 | A 分 | 反向建议 B | B 分 |
| --- | --- | --- | --- | --- |
| 0x1275B0 | 0x1273E0 | 1/2 | 0x127210 | 1/2 |
| 0x294AC0 | 0x2941E0 | 1/2 | 0x294720 | 1/2 |
| 0x733D20 | 0x733B90 | 1/2 | 0x733980 | 1/2 |
| …（其余 5 条同） | | | | |

原因：这些是**同形兄弟**，A 和 B 的字节几乎一样，它们的被调也是兄弟、一一对应，
翻译后集合仍然同构。用调用关系分不开一对"调用关系也相同"的函数。

**结论**：`callee-pick` 现有的用法（AOB 多候选时按交集打分选最优）是对的，但上限就在这里——
能处理"被调不同"的候选，处理不了"被调也同构"的兄弟。那 8 条（conf3 的 0.085%）不值得
再设计机制，`roundtrip.py` 已经把它们标出来，人工确认更划算。

## 七、插件实际成功率

SDK（`Civ6DllMods/include/Civ6SDK`）的绑定链是**串联**的：

```
mangled 名 → 符号库查出【符号库版本】的 RVA
          → SymbolMatch 矫正到【运行时版本】
          → hook
```

所以全局匹配率不是插件成功率，必须按 SDK 的绑定逐条验：

| 指标 | 数字 |
| --- | --- |
| SDK GameCore 绑定 | 3,950 |
| 符号名命中当前符号库 | 3,950（100%） |
| RVA 与当前版本一致 | 3,950（100%） |
| **SymbolMatch 能矫正** | **3,832（97.01%）** |

失败的 118 个：

| 类别 | 数量 | 处置 |
| --- | --- | --- |
| ≤24 字节 getter/setter | 100 | 自己内联实现（有结构体布局） |
| 虚函数（与上重叠） | 93 | 走 vtable 或自实现 |
| `Exports::*` 转发层（给 Lua） | 15 | 走 Lua 接口 |
| 真同构大函数 | **1** | 走 callee 序列（已验证可解） |

那唯一的 1 个：

```
GameEffects::GameEventHandler::OnUnitPromotionRevoked_DetachGameEffects（759 字节）
与 OnUnitAbilityRevoked_DetachGameEffects 相比，16 个 call 里只有第 0 个不同
（GetUnitPromotionDefinition vs GetUnitAbilityDefinition），其余 15 个完全相同
```

扩窗口到 128 能把 4 个候选收敛到 2 个，但剩下两个连完整 759 字节都逐字节相同
（ICF 折叠）。**AOB 确实无法自证它。**

### 修正：它靠 callee 序列可以解出来

原先记的"放弃"是错的。这条函数的 **call[0] 与 Ability 版本指向不同**，而两个 callee
都是 pdata 内 20 字节的 getter，各自有跨版本唯一的 AOB：

| callee | 最短唯一 AOB（15 字节） | 新映像命中 |
| --- | --- | --- |
| GetUnitPromotionDefinitions | 48 83 EC 28 E8 ?? ?? ?? ?? 48 05 58 2C 00 00 | 唯一 @ 0x7D1BC0 |
| GetUnitAbilityDefinitions | 48 83 EC 28 E8 ?? ?? ?? ?? 48 05 20 2B 00 00 | 唯一 @ 0x7D1AC0 |

差别在那条 add rax, imm32，而 imm32 **不在掩码范围内**，所以两条能分开。

拿它 16 个 callee 里**已被 pdata 映射**的 13 个逐个取调用者交集：

| 约束 | 调用者数 | 交集 |
| --- | --- | --- |
| 0x7D1B80 -> 0x7D1BC0 | 34 | 34 |
| 0x92F240 -> 0x92F280 | 6 | **1** |
| （后续 11 条） | — | 保持 1 |

第 2 条就收敛，最终候选 **0x96EEC0**。双重确认：64 字节掩码字节验证通过；
它的 call[0] 指向 0x7D1BC0，即 Promotion 的 getter 新地址；位移 +0x40 与 getter 自身一致。

所以 **fail-closed 不必放弃它**，缺的只是加载器叶子 AOB 阶段里的 vice 候选选择
（现在 VerifyVices 只作用于 pdata 的 mapping，不参与叶子阶段的挑选）。

## 八、准确性与结论

**符号名不能当标准答案**：两边的 mangled 名本身也是由类似的迁移逻辑生成的，
实测有多处"代码是同一个函数、名字却对不上"（`GetTypeDisplayName`/`GetTypeName`、
lua 那族 `long`/`long long`）。

可用的客观判据是三样：

1. **字节**：AOB 指纹（按 `windowOffset` 对齐）在目标处逐字节比对。不符 = 确凿错误；
   相符是必要条件、不是充分条件（rel32 被通配）。
2. **结构**：旧函数的被调 / 调用者 / 字符串，与目标处实际引用的做交集。
3. **往返一致性**（`tools/roundtrip.py`）：用新素材建反向容器，从新映像匹配回旧映像，
   和正向映射比对。完全不依赖名字。

现行准确性（GameCore，往返比对 44,587 条）：

| 档位 | 互证 | 矛盾 | 单向 | 矛盾率 |
| --- | --- | --- | --- | --- |
| conf1（锚点/字符串/传播） | 12,706 | 0 | 1 | 0.000% |
| conf2（AOB/vtable/裁决） | 9,926 | 0 | 0 | 0.000% |
| conf3（段内配对） | 9,384 | 8 | 11 | 0.085% |
| 叶子 | 12,157 | 1 | 391 | 0.008% |
| **合计** | **44,175** | **9** | **403** | **0.020%** |

结论：

1. **强/中证据 22,632 条往返零矛盾**，可以按"已验证"使用。
2. **段内配对（conf3）是唯一还有系统误差的档**：矛盾 8 条，全部是同族同形、
   只差 rel32 的兄弟函数——这类只能靠"目标身份"判定，两个方向都还没有把目标译过来比。
3. **叶子准确率没问题**（12,549 条 1 条矛盾），覆盖率是短板：GameCore 66.99%，
   剩余多为同形小函数（指纹命中 >5 处）。
4. **SDK 里的 RVA 兜底价值仍然很低**，名字查不到时才生效；建议只写 mangled 名，
   让失败显式暴露。
5. **全局变量跨版本定位不可行**（内容反查 0 命中），只能靠名字。

## 九、复现

```bash
# 构建分析器（一次；产物放 _tmp/，不覆盖仓库里的 tools/buildcalc.exe）
mkdir _tmp
cmd /c E:/VisualStudio/Products/VC/Auxiliary/Build/vcvarsall.bat x64 \& \
  cl /nologo /O2 /EHsc /std:c++17 /utf-8 /Fe:_tmp/buildcalc.exe tools/buildcalc.cpp \
  DllLoaderRuntime/NormHash.cpp third_party/hde/hde64.c third_party/lzma/LzmaDec.c /link /SUBSYSTEM:CONSOLE

# DX11 / DX12 / GameCore 三个模块（imageId: 1 / 2 / 5）
# 容器用 DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp（container.py build 产出）
_tmp/buildcalc.exe match tools/materials_old/images/CivilizationVI_old.exe \
  ".../Win64Steam/CivilizationVI.exe" DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp 1 --dump _tmp/map_dx11.tsv
_tmp/buildcalc.exe match tools/materials_old/images/CivilizationVI_DX12_old.exe \
  ".../Win64Steam/CivilizationVI_DX12.exe" DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp 2 --dump _tmp/map_dx12.tsv
_tmp/buildcalc.exe match tools/materials_old/images/GameCore_old.dll \
  ".../DLC/Expansion2/Binaries/Win64/GameCore_XP2_FinalRelease.dll" \
  DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp 5 --dump _tmp/map_gc.tsv

# 未匹配原因分类已内建在输出里（多头哈希 / 已被占 / 尺寸分布 / 覆盖来源）

# 往返一致性（准确性度量，不依赖符号名）
python tools/roundtrip.py --forward _tmp/map_gc.tsv --module gamecore

# 重建容器（改动了旧库素材或 AOB 生成逻辑时才需要）
python tools/container.py build \
  --dx11-json tools/materials_old/CivilizationVI_old.symdb.json \
  --dx11-exe tools/materials_old/images/CivilizationVI_old.exe \
  --dx12-json tools/materials_old/CivilizationVI_DX12_old.symdb.json \
  --dx12-exe tools/materials_old/images/CivilizationVI_DX12_old.exe \
  --gamecore-json tools/materials_old/GameCore_old.symdb.json \
  --gamecore-dll tools/materials_old/images/GameCore_old.dll \
  --out DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp --buildcalc tools/buildcalc.exe
```

输出里含 vtable 定位率与 pdata 内未匹配的 AOB 贡献，两者都要一起看。

改动任何匹配逻辑后，先跑 `--module all` 与本文第三节的数字对比，确认没有退化。

## 五、当前两轮 vtable 基准（v11）

第二轮用“候选 vtable − 第一轮已占用 vtable”消歧，再回填槽位。完整 function 符号覆盖：

| 模块 | 总体 | pdata | 叶子 |
| --- | ---: | ---: | ---: |
| DX11 | 57,853 / 60,699 = 95.31% | 45,989 / 46,821 = 98.22% | 11,196 / 13,885 = 80.63% |
| DX12 | 57,983 / 60,921 = 95.18% | 46,384 / 47,054 = 98.58% | 11,093 / 13,873 = 79.96% |
| GameCore | 39,882 / 43,773 = 91.11% | 32,006 / 32,082 = 99.76% | 7,844 / 11,695 = 67.07% |
| 合计 | **155,718 / 165,393 = 94.15%** | **124,379 / 125,957 = 98.75%** | **30,133 / 39,453 = 76.38%** |

相对 v9（155,678 条）新增 40 条 function，无修改、无丢失。
AOB 全文冲突仍为 DX11 2 / DX12 1 / GameCore 0。

典型恢复：

```text
旧 GetUnit vtable  0xAB5B30 -> 新 0xAB5BD0
旧 GetUnit         0x95B1C0 -> 新 0x95B200
```

GetUnit 是叶子，回填来自 Unit vtable 的 slot 0/8，而不是短 AOB 直接命中。
