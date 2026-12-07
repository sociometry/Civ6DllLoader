#pragma once

// Shared by C++ and RC: the RCDATA 105 version resource and kLoaderRuntimeVersion come from these.
// 1.2.0：符号库按当前游戏映像重建（imageId=1 0x36D2000/0x6AE8EA29、
// imageId=2 0xFE23000、imageId=5 0xC60000/0x6AE8E9D4）。基线变了就必须抬版本号，
// 否则新旧两份都叫 1.1.2，自更新（best.version <= 当前版本 即不升级）无法替换旧安装。
// 1.3.0：Effect 注册改为纯机制层（插件提供 Apply/Remove/SupportsRemove 三个回调，
// Loader 只负责接线），EffectDomain 扩到 8 个域并补了域转发 —— 插件拿到的是具体
// 实体指针而不是 shared_ptr。这是 HookAPI 语义变化，Loader 与插件必须同版本重编。
// 1.3.1：撤销 1.3.0 的"域转发"设计。原版里"shared_ptr -> 实体"的转换分两套写法：
// A 类在 [5] 里 QI 后尾调用 [12]（run 在转发中丢失），B 类把同样的事内联在 [5] 里。
// 槽 12/13 不是通用契约，而且原版根本没有 Improvement 域的转发器。
// 插件回调改为坐在槽 5/6 上直收 shared_ptr<IModifierObject>；取值用 common/HookAPI.h
// 里 header-only 的 HookSubjectQuery / HookSubjectCall 模板（不占 ABI 槽）。
// ModifierEffectDesc 去掉 domain 字段 —— 二进制不兼容，插件必须用新头文件重编。
//
// 1.4.0：把"转换"从插件搬回 Loader。1.3.1 让插件自己调 HookSubjectQuery 做 QI，
// 理由是热路径不该走 HookAPI 表 —— 这个理由成立，但结论下错了：转换本来就不必
// 走表，Loader 在 ForwardApply 内部直接调即可，零锁零鉴权。
// 现在 ModifierEffectDesc 多了 subjectCount + subjects[]（最多 8 个 GUID），
// Loader 在进 Apply 之前逐个 QI 好，回调签名改为
//   Apply(void* self, const ModifierSubjects* subjects, int run)
// 插件侧不再出现 QueryInterface、-8 偏移、哨兵值判断。
// 原版每个 effect 只硬编码一个 GUID（它们的 effect 通常只对一种对象有效）；
// 换数组是因为同一个壳可能同时响应多个接口 —— Objects::Improvement 就同时是
// City / Improvement / Plot / Player / Team / Game 六个。
// 二进制不兼容，插件必须用新头文件重编。
//
// 1.5.0：新增 RegisterRequirement（见 HookAPI.h 的 RequirementDesc），
// 这是**追加**一个 ABI 槽，旧插件不受影响（它们按自己的编译期布局解析表，Query 按名字取，
// 多出来的槽它们根本不会问）；新插件必须用新头文件重编才拿得到这个入口。
// 取参工具 HookRequirementArgumentString 是 header-only inline（不占 ABI 槽，与 Effect 侧
// 一致）：纯偏移自解析定义的参数 vector，编进插件即可，不经 Loader。
//
// 1.5.5：匹配结果的可信度修正（映射表本身可能给出"可读但错误"的地址）：
//   1) VerifyMappedByAob 失败的条目从 ctx.map 里剔除并置 kUnmatched —— 原先只跳过
//      flatMap，CorrectRvaLocked 快表未命中回落到表中查找时仍会返回那条未经确认的映射。
//   2) 新增 SymbolMatch::InvalidateContext：加载映像与 sidecar 不符时真正作废矫正表
//      （原先只打日志说 "correction disabled"，代码里没有任何禁用动作）。
//   3) PE 头身份相同但 .pdata 指纹不同时不再判 identical —— 恒等短路会让查询原样返回
//      旧 RVA，即便函数表已经变了，而且连字节确认都不会走。
// 插件侧随之把取址收敛到 RVA/符号（AOB 只留数据槽），并要求全表解析成功才装钩。
//
// 1.5.4：跨版本匹配的五处判据修正（详见 docs/MATCH_HANDOVER.md）：
//   1) caller-side 恢复的候选加尺寸相容门（0.67~1.5 倍）——原来会把 61 字节的函数
//      配到 109 字节那个身上，写成 conf=1 强证据，还把正确槽挤给插值。
//      实测 matched +95、AOB 校验判定为错的条目从 412 降到 95。
//   2) g_strings 补上"从 ctx 搬回全局"——字符串阶段此前一直空转（0 条）。
//   3) 早期传播 3 轮 → 8 轮（离线镜像跑到收敛）。
//   4) body-AOB 不再把字符串占的叶子槽算作已用（5,235 → 13,669）。
//   5) 去掉 gap fill 之前的第二次 vice 复核（撤掉的槽又被插值填回，净损）。
//
// 1.5.3：匹配从"用已加载模块"改成"读磁盘映像"（不受 MinHook/第三方补丁改写影响），
// 并在启动时把三个映像（当前 exe / 另一个 exe 变体 / GameCore XP2）一次建完、写缓存；
// 缓存升 v4，存 mapping + conf + leafMap 的完整状态，命中即整条管线短路
// （实测 19.5 s → 82 ms）。磁盘映像里的绝对指针是**链接基址**下的值，所以 vtable 定位
// 必须用 OptionalHeader.ImageBase 作基准，不能拿缓冲区地址——否则一个都搜不到。
//
// 1.5.2：sidecar 换成**当前游戏版本**的素材重建（DX11 pdata 46,822 / SizeOfImage 0x36D2000、
// DX12 47,054 / 0xFE23000、GameCore 32,082 / 0xC60000）。旧容器基于上一版 exe
// （46,821 / 0x36D1000），插件写的 RVA 在匹配表里查不到，运行时会打
// "no pdata correction" 并退回 AOB。以后 members/old 素材只作离线匹配测试用，
// 发布容器一律用当前版本重建。
//
// 1.5.1：匹配链路三处行为修正，映射结果与 1.5.0 不同，必须抬版本号（否则自更新
// 判定 best.version <= 当前版本 而不替换旧安装）：
//   · call 枚举改为 hde64 逐条解码，与容器构建期口径一致。原先按字节找 0xE8，lea 的
//     disp32 里那个 E8 会被多算一条 call，序号从此整体错位（operator<< 被推成 operator>>）。
//   · AOB 种子续比两边都 +8。旧实现 img 侧漏了 +8，必配段超过 8 字节的条目命中数恒为 0，
//     被判"无命中"（叶子 AOB 恢复 159 → 974）。
//   · 唯一性收口：一个新函数只能被一个旧函数占用（按 conf → 被调集合裁决，判不出来全撤），
//     leafMap 再与 mapping 去重。此前两个旧函数会写进同一个新函数。
#define CIV6_DLL_LOADER_VERSION_MAJOR 1
#define CIV6_DLL_LOADER_VERSION_MINOR 5
#define CIV6_DLL_LOADER_VERSION_PATCH 5

// RCDATA: magic(DWORD), format/major/minor/patch(WORD).
// This identifies a format, not an authenticated publisher.
#define CIV6_DLL_LOADER_VERSION_RESOURCE_ID 105
#define CIV6_DLL_LOADER_VERSION_MAGIC 0x54523643L
#define CIV6_DLL_LOADER_VERSION_FORMAT 1
