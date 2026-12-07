# 跨版本符号匹配：交接文档

> 写给接手的人。目标不是把每个函数讲清楚，而是让你能在半天内判断：
> 改一处会不会崩、数字对不对、错了往哪查。
> 最后更新：2026-12-03

---

## 一、这件事在做什么

游戏更新后，旧符号库（sidecar 容器）里记的 RVA 全部失效。跨版本匹配要做的是：
**拿旧库的每个函数，在新映像里找出它现在在哪个地址**，结果写进缓存供插件用。

两条实现并存，必须保持等价：

| 实现 | 位置 | 用途 |
| --- | --- | --- |
| **loader** | `DllLoaderRuntime/SymbolMatch.cpp` | 实盘运行，插件真正用的 |
| **离线镜像** | `tools/matchmode.cpp`（编进 `tools/buildcalc.exe`） | 不装游戏也能跑，做回归基准 |

离线镜像是标准答案，但**它不是绝对正确**——第五节讲怎么用 AOB 判真伪。

---

## 二、当前状态（2026-12-03）

### 2.1 匹配率

输入固定为：旧容器（`tools/materials_old`）+ 当前 exe（DX11 `0x36D2000/0x6AF3BD12`）。

| 模块 | loader | 离线镜像 | 差 | 匹配率 |
| --- | --- | --- | --- | --- |
| DX11 | **46,356** / 46,821 | 46,389 | -33 | 99.01% vs 99.08% |
| DX12 | **46,822** / 47,054 | 46,789 | **+33** | 99.51% vs 99.45% |
| GameCore | **32,064** / 32,082 | 32,034 | **+30** | 99.94% vs 99.86% |

DX12 与 GameCore 已超过离线镜像；DX11 差 33 条，其中大部分是物理上不可判定的
ICF 同名竞争（见 6.1）。

### 2.2 正确性（比匹配率更重要）

用容器的函数体 AOB（body+mask，最长 61 字节）逐条校验两边目标不同的条目：

| | 修复前 | 修复后 |
| --- | --- | --- |
| 错位总数 | 867 | **451** |
| 离线对 / loader 错 | 412 | **95** |
| loader 对 / 离线错 | 15 | 16 |
| 两边都通过（字节相同，判不了） | 437 | 338 |

**loader 现在比离线镜像更准。**

### 2.3 性能

冷启动（跑完整管线）：DX11 约 18 s、DX12 约 25 s、GameCore 约 5 s，三张表一次建完，
写完缓存直接 `ExitProcess`，提示请重新启动。
热启动（缓存 v4 命中）：82 / 75 / 51 ms。
同版本（当前容器）：恒等路径 64 / 64 / 38 ms，不写缓存。

---

## 三、本轮改了什么，为什么

按影响从大到小排。每条都写清原理和实测数字。

### 3.1 caller-side 恢复漏了尺寸检查（本轮最重要）

**症状**：`0xF80570`（size=61）被匹配到 `0x98DB70`（size=109），conf=1。

**定位过程**（方法论比结论更有用）：

1. 用 dump 对比 loader 与离线，找出 867 条两边目标不同的条目。
2. 用容器 AOB 逐条校验，得出 412 条离线对、loader 错。
3. 在 `AlignTables` 前后各打一次 `TRACE`，发现错配在 `after-align` 就已存在。
4. `AlignTables` 里能写 conf=1 的只有四处：锚点、head-hash 恢复、caller-side、reconcile。
   逐个加约束排除：锚点（同 key 726 个候选，不可能唯一）→ head-hash（加了尺寸优先+比值
   上限仍配错）→ 只剩 caller-side。

**根因**：`RecoverByCallers`（调用者方向恢复，`SymbolMatch.cpp` 约 1002 行）用调用者的
call 目标交集定位被调函数，但候选选择里只有 `if (newUsed[ni2]) continue;`，**不看新函数
的尺寸**。调用者映射一旦有错，交集里就会冒出尺寸差一截的、同样被调用的函数。

**修复**：

    const uint32_t osz = oldTable[oi].size, nsz = newTable[ni2].size;
    if (osz != 0 && nsz != 0) {
        const double rr = static_cast<double>(nsz) / static_cast<double>(osz);
        if (rr < 0.67 || rr > 1.5) continue;
    }

**效果**：matched +95（46,261 → 46,356），错配 412 → 95，错位 867 → 451。
匹配数和正确性同时改善，说明这条错配原来还挤掉了正确结果。

**为什么是 1.5 倍**：跨版本函数确实会变长变短（实测 25% 的映射 size 不同），
但极少超过 1.5 倍。离线镜像没有这个漏洞，因为它的 v6 判据带了候选在新侧被调用的次数
等于旧函数调用者数的约束，尺寸差一截的基本过不了。

### 3.2 `g_strings` 从未搬回全局（字符串阶段长期空转）

**症状**：日志里 `[stage] strings 0.0 ms`，且从不出现 `early string recovery`。

**根因**：`BuildNewTable` 把 `viceData`、`aobOrder` 从 `ctx` 搬回全局，**唯独漏了 `strings`**。
于是 `ResolveLeavesByStrings` 一直在空池上跑。这与 `docs/ARCHITECTURE.md` 里记的
「vice 阶段曾长期空转」是同一个坑的第二次翻车。

**修复**：在 `g_aobOrder = std::move(ctx.aobOrder);` 后面补 `g_strings = std::move(ctx.strings);`。

**效果**：字符串阶段 0 → 4,627 条。

**教训**：`ctx` 与 globals 之间是双向搬运，加字段时两边都要改。
`RestoreContextFromGlobals` 里已有反向搬运，只补了半边。

### 3.3 传播轮数写死 3 轮

离线镜像是 `for (round = 0; round < 8 && ...)`，跑到不再增长。loader 的调用点传的是 `3`，
但实测第 3 轮还能收 3,940 条。改成 8 后早期传播 23,592 → 27,092。

注意 `maxRounds` 参数默认就是 8，是调用点写死了 3。

### 3.4 AOB 阶段把字符串占的叶子槽也算已用

loader 的 body-AOB 在标记占用时额外把 `earlyLeaf`（字符串阶段写进 leafMap 的槽）标为已用；
离线镜像的 `runAobRecovery` 只算 pdata mapping 占的槽。

这一条让 body-AOB 从 5,235 涨到 **13,669**。代价是 AOB 可能抢叶子槽，由后面的唯一性收口兜底。

### 3.5 去掉第二次 vice 校验

离线只有一次 vice 复核（传播之后、head-hash 之前）。loader 在 `gap fill` 之前还有第二次，
每次撤掉约 1,600 条，撤掉的槽又被插值重新填上——净效果是把已定位的换成猜的。
用 `#if 0` 关掉（保留代码便于 A/B）。

### 3.6 callee-pick 改位置精确匹配

原来用集合交集打分（候选调用了多少旧侧被调过的函数），同类函数之间必然大量并列，只收敛 18 条。

改成：用 `fwd`（旧 RVA → 新地址，只收强/中置信度）把旧侧第 k 条 call 的 callee 译成新地址，
候选的第 k 条 E8 必须**精确等于**它。要求**至少 2 条约束**才采纳（1 条约束的区分度接近于零，
实测会把错配率从 11% 拉到 47%）。

候选仍来自 AOB 种子（`bySeed`），比离线用的头哈希候选更精准。效果：18 → 147 条。

### 3.7 head-hash 恢复的候选优先同尺寸

head-hash 只覆盖函数前 `min(prolog, 32)` 字节，前缀撞车是常态。候选里优先挑 size 完全相同
的，能唯一就采用。效果：67 → 1,139 条（其中 569 条走尺寸优先）。

### 3.8 reconcile 保留真实置信度

`ReconcileContentOverFill` 把 leafMap 的映射覆盖到 mapping 时，原来硬编码 `conf = 1`，
于是 AOB/vtable 级（conf=2，判据不检查尺寸）的猜测被洗成强证据。

改成从 `g_leafConf` 取真实来源：

    const auto lcIt = g_leafConf.find(oldTable[i].begin_rva);
    conf[i] = (lcIt != g_leafConf.end() && lcIt->second != 0) ? lcIt->second : 2;

### 3.9 试过但失败的改动（别再试一遍）

| 改动 | 结果 | 原因 |
| --- | --- | --- |
| 段内配对改整表一段（对齐离线 `fillByKey(0,n,0,m)`） | gap fill 17,628 → **1,788**，matched 崩到 36,936 | 整段的 `lastj` 跨全表延续，某个 key 的指针一过头后面全填不上 |
| 内容优先前移到收口之前（对齐离线顺序） | matched -37，dup-slots 23 → 57 | 离线能这么做是因为它的收口规则不同，直接照搬更差 |

---

## 四、怎么验证（每次改完都要做）

### 4.1 跑一次实盘

    # 用旧容器编译（必须 Rebuild，增量编译不会重编资源）
    rm -f DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp
    cp -f _tmp/c_19cc1d0.xp DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp
    "E:/VisualStudio/Products/MSBuild/Current/Bin/amd64/MSBuild.exe" \
        DllLoaderRuntime/DllLoaderRuntime.vcxproj -t:Rebuild \
        /p:Configuration=Release /p:Platform=x64 /m /v:minimal

    # 部署到两处（缺一不可），清缓存，启动
    #   Win64Steam\winmm.dll
    #   Mods\FourRing\Binaries\Win64\Civ6DllLoader.runtime.dll

    # 跑完看日志
    tail -40 ".../Logs/Civ6DllLoader_Loader.log"

**必须 Rebuild**：`-t:Build` 在只换 sidecar 时不重编 `.res`，会静默产出恒等版
（表现：日志 `old=46822` 而不是 46,821，74 ms 就结束）。这个坑踩过两次。

### 4.2 跑离线镜像（基准）

    ./tools/buildcalc.exe match \
        tools/materials_old/images/CivilizationVI_old.exe \
        "<当前 exe>" \
        _tmp/c_19cc1d0.xp 1 \
        --dump _tmp/map_dx11.tsv

**四个参数**：`<old.exe> <new.exe> <容器> <imageId>`。少传或多传都会得到错误数字
（只传两个时跑出 30,216，差点误判为离线工具失效）。

### 4.3 用 AOB 判真伪（关键）

匹配率高低不能说明对错。判真伪：容器每个函数都带函数体 AOB，在两个候选地址处逐字节比对
（mask 为通配），通过的那个是对的。

步骤：

1. 解析容器的 pdata 表 + AOB 段。AOB 段按符号顺序排列，每个 Function 符号一条：
   `u32 packed`（低 24 位 = bodySize，高 8 位 = uniqLen）、`u16 windowOffset`、
   `u64 fullHash`、`body[bodySize] + mask[bodySize]`、`u32 nVices` + `nVices*8`；
2. 用 `pefile` 把新 exe 铺成映像（`sections[i].get_data()` 拷到 `VirtualAddress`）；
3. 对每条两边目标不同的条目，在 `目标RVA + windowOffset` 处比对 `body+mask`；
4. 统计离线通过/loader 不通过、loader 通过/离线不通过。

---

## 五、怎么调试（定位一个具体条目为什么配错）

这套方法在 3.1 里救过一次，值得照抄。

### 5.1 单条追踪

`SymbolMatch.cpp` 里有 `traceOne(tag)`（调试用，提交前应删），在 align 后、gap fill 后、
vtable 后、final 各打一次。把 `kProbe` 换成要查的 old_rva。

判读：如果 `after-align` 就是错的目标，问题在 `AlignTables` 内部；如果 `after-gapfill` 才变，
问题是插值。

### 5.2 缩小到具体阶段

`AlignTables` 里能写 `conf=1` 的地方只有四处，逐个排除：

| 位置 | 判据 | 怎么排除 |
| --- | --- | --- |
| 锚点 | size + unwind_hash 在新侧唯一 | 查同 key 候选数，>1 就不可能 |
| caller-side | 调用者的 call 目标交集 | 看 `caller-side recovery matched` 数量变化 |
| head-hash 恢复 | 新侧该哈希唯一 | 加尺寸约束后看这条是否还错 |
| reconcile | 从 leafMap 覆盖 | 只覆盖 conf=3 的条目，数量很小 |

### 5.3 dump 对比

在 `%TEMP%` 建标志文件 `civ6_dump.flag`，loader 会把最终映射写成
`%TEMP%\civ6_symdump.<imageId>.tsv`（格式与离线 `--dump` 相同）。

用**标志文件而不是环境变量**——游戏启动后可能重新 spawn 自己，环境变量会丢。

### 5.4 读日志的顺序

正常一天的日志（DX11）：

    identity 或 cross-version 判定
    early string recovery matched N
    early propagation (depth3) matched N
    aob-check revoked N
    early vice clean rejected N
    head-hash size-preferred N, size-rejected N
    head-hash global recovery matched N (ambiguous N)
    body-AOB recovery matched N
    caller-side recovery matched N
    [stage] matched after align: N          <- 关键中间态
    leaf-aob / callee-prop / strings 各阶段
    callee-pick N, ambiguous N
    content-over-position N
    uniq dup-slots N, released N
    leafMap dedupe N
    table ready old=... new=... matched=... took=...

`matched after align` 是最有用的一个数：它把内容证据阶段和插值阶段分开，两边的差异基本
都落在这两个数上。

---

## 六、已知问题

### 6.1 DX11 还差 33 条，其中大半不可判定

剩余缺口里约 53 条是 ICF（相同代码折叠）同名竞争：两个旧函数在新版里合并成一个，
物理上只能选一个。两边的 AOB 校验都通过（字节完全相同），任何判据都分不出来。
剩下的分布在插值的猜测差异上。

**不要为这几条去调判据**——代价是引入更多错配。

### 6.2 段内配对（插值）是纯位置猜测

`FillGapsDeferred` 把同 key（size + unwind_hash）的旧条目按顺序配给同 key 的新槽。
它看不见函数内容，只能靠顺序大概率不变。

剩下 338 条两边都通过 AOB 的错位，绝大多数是插值的差异——两边都对不上真实身份，
只是猜的位置不同。

### 6.3 待清理

- `SymbolMatch.cpp` 里的 `traceOne` 与四处调用（调试用，提交前删）
- `_tmp/` 下的一次性脚本（`verify133.py` / `cmp.py` / `sizemism.py` / `holder.py` 等）
- `tools/_match_offline_tmp.py`（恢复出来的老 Python 工具，用完即删）
- `%TEMP%/civ6_dump.flag`（调试标志，删掉才不写 dump）

---

## 七、关键文件与命令

| 路径 | 说明 |
| --- | --- |
| `DllLoaderRuntime/SymbolMatch.cpp` | 匹配主体（约 4,100 行） |
| `DllLoaderRuntime/RuntimeEntry.cpp` | 启动顺序：自更新 → `InitSymbolMatch`（三表一次建完）→ 退出 |
| `DllLoaderRuntime/MatchSplash.cpp` | 跨版本匹配时的置顶提示窗 |
| `tools/matchmode.cpp` | 离线镜像（编进 `buildcalc.exe`） |
| `tools/container.py` | 容器构建（AOB / 头哈希 / vices 都在这里生成） |
| `docs/MATCH_BASELINE.md` | 历史基线数字（注意顶部那条不可复现的注记） |
| `docs/ARCHITECTURE.md` | 整体架构，阶段 A 是匹配链路 |

**常用命令**：

    # 离线镜像跑一次
    ./tools/buildcalc.exe match <old.exe> <new.exe> <容器> <imageId> --dump out.tsv

    # 实盘日志
    tail -f ".../Logs/Civ6DllLoader_Loader.log"

    # 容器模块信息（imageId / pdata / symbol / aob 各段的偏移与数量）
    python -c "import lzma,struct; ..."   # 解析代码见 _tmp/vtslot.py

---

## 八、给你的三条建议

1. **改判据前先跑 AOB 校验**。匹配率上升可能只是猜得更大胆，正确性才是验收标准。
   本轮 3.1 就是典型：加一条约束，匹配数和正确性同时改善。

2. **不要相信离线镜像是对的**。它是基准，但也会错——本轮实测它有 16 条被 AOB 判定为错。
   两边都不完美，用第三方证据（AOB）裁决。

3. **改完必须 Rebuild 并确认日志里的 `old=` 是 46,821**。否则你测的是恒等路径，
   什么结论都得不出。

