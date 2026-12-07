#pragma once
#include <cstdint>
#include <cstddef>

namespace NormHash {
    // FNV-1a 64 位哈希
    // hash = 0xcbf29ce484222325; for each byte b: hash = (hash ^ b) * 0x100000001b3（64位回绕）
    uint64_t Fnv1a64(const uint8_t* data, size_t len);

    // 归一化上下文：判据与 tools/aobgen.py 的 instruction_mask 完全对齐所需的信息。
    // 缺任何一项都会退化成"只能清位置相关字节"，与 aobgen 不再同口径。
    struct Context {
        uint32_t codeRva   = 0;   // code 在映像里的 RVA（算分支目标用）
        uint32_t funcBegin = 0;   // 函数起点 RVA
        uint32_t funcEnd   = 0;   // 函数结束 RVA（不含）
        uint32_t dataFloor = 0;   // 数据段最小 RVA；0 = 未知，跳过该判据
        uint32_t imageSize = 0;   // 映像大小；movabs imm64 判是否落在映像内，0 = 未知
    };

    // 归一化函数头哈希：对函数头字节按 aobgen 的 mask 规则归一化后，取前 16 字节算 FNV-1a 64。
    //
    // 规则（与 aobgen.instruction_mask 一一对应）：
    //   · 相对分支：目标在 [funcBegin, funcEnd) 内则保留 imm（函数内跳转随函数一起搬家，
    //     相对偏移稳定，保留它换判别力）；跳出函数体则清零。
    //   · RIP 相对 disp32：清零（数据段搬家就变）。
    //   · 寄存器相对 disp32 且值 >= dataFloor：清零（数据表索引 / 全局地址）。
    //     负值不处理——符号扩展值不可能是数据地址。
    //   · movabs imm64 且值落在映像内：清零。
    //   其余字节原样参与哈希（含 [rcx+0x80] 这类结构体字段偏移）。
    uint64_t NormalizedHeadHash(const uint8_t* code, size_t codeLen, const Context& ctx);

    // 无上下文版本：只知道字节，退化为"清所有相对分支 imm + 位置相关 disp32"。
    // 只用于拿不到函数边界/数据段的场合；跨版本判据请用带 Context 的重载。
    uint64_t NormalizedHeadHash(const uint8_t* code, size_t codeLen);

    // 整个函数体的归一化哈希（加分项，不作否决判据）。
    // 规则与 NormalizedHeadHash 相同，但作用于 [0, n) 全部字节，n 上限 4096。
    // 实测跨版本稳定率 99.1%（3000 对真值里 27 个变），变化几乎全部来自
    // mov [reg+disp] 的结构体字段偏移——真实数据布局改动，掩码救不了。
    uint64_t MaskedBodyHash(const uint8_t* code, size_t codeLen, const Context& ctx);
}
