#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""container.py - 符号库 sidecar 容器的唯一构建入口

只负责容器与信封这一层：
    JSON + 配套 PE -> 单模块容器 -> pack -> C6XC 信封 -> 校验 -> 部署
symdb JSON 由 tools/gen_symdb_json.py 生成，本脚本不产生 JSON。

所有输入路径都是显式参数；脚本内部不猜游戏目录、不读注册表、没有默认路径。

    container.py module   --image-id <id> --json <J> --pe <PE> --bin <OUT>
    container.py pack     --module <bin> [--module ...] --out <PACK> [--list <bin>]
    container.py compress <PACK> <OUT.xp>
    container.py validate <FILE> [<FILE> ...]
    container.py aob      --xp <XP> --dx11 <EXE> --dx12 <EXE> [--emit-cpp]
    container.py build    --dx11-json J --dx11-exe E --dx12-json J --dx12-exe E
                        --gamecore-json J --gamecore-dll D --out <DEPLOYED.xp>


================================================================================
容器格式（小端，唯一 v1，"C6SD"）
================================================================================
  Header (32B, CTR_HDR):
    +0   char   magic[4]          = "C6SD"
    +4   uint32 version           = 1
    +8   uint32 moduleCount
    +12  uint32 moduleTableOffset = 32
    +16  uint32 moduleTableSize   = moduleCount * 64
    +20  uint32 dataOffset        (第一个模块数据的起始, 8 对齐)
    +24  uint32 flags
    +28  uint32 reserved
  ModuleDesc (64B, DESC, 紧跟 header):
    +0   uint32 imageId           (1=ExeDx11, 2=ExeDx12, 5=GameCoreXP2)
                                   ⚠️ 只支持这三个值。HookImageId 枚举里的 3=GameCoreBase /
                                   4=GameCoreXP1 是保留值，运行时 SymbolMatch 遇到它们会
                                   直接判为 unsupported 并【拒载整个容器】，所以别打进去。
    +4   uint32 baseSizeOfImage
    +8   uint32 baseTimeDateStamp
    +12  uint32 pdataOffset       // 以下 offset 均为文件绝对偏移
    +16  uint32 pdataCount
    +20  uint32 symbolOffset
    +24  uint32 symbolCount
    +28  uint32 vtableOffset
    +32  uint32 vtableSlotCount
    +36  uint32 heapOffset
    +40  uint32 heapSize
    +44  uint32 aobOffset
    +48  uint32 aobSize
    +52  uint32 reserved[3]
  Data: 每个模块的 5 个块依次排列（pdata / symbol / vtable slots / heap / aob，均 8B 对齐）

  pdata 表   16B/条 (PDATA_ENTRY):  <IIQ> begin_rva, size, unwind_hash(fnv1a64)
  符号表     32B/条 (SYMBOL_ENTRY): <III BHB Q II>
               dem_off, man_off, old_rva, kind(0=func / 1=vtable), u16 slotCount,
               u8 reserved, head_hash, r2=旧函数 size, r3=0
               （vtableSlotCount 走 16 位 <BHB>，装载时再扩成 u32；旧容器 r2=0）
  vtable 槽  8B/条 (VTABLE_SLOT):  <II> slotOffset, funcRva
  heap       变长:  名字池，NUL 结尾，offset 0 保留
  aob        变长(v4):  <I packed> + <H windowOffset> + <Q fullHash> + body[bs] + mask[bs]（bs <= MAX_AOB=64）
                    packed 低 24 位 = bs，高 8 位 = uniqLen（最短唯一前缀长度，0=未算出）

  各段在模块内按 [pdata, symbol, vtable, heap, aob] 顺序 8 字节对齐依次排列（padding8 补齐），
  所以"前一段末尾 == 后一段 offset"只在恰好对齐时成立，中间可能有填充字节。
  validate 实际检查的是【各段是否都落在容器 blob 范围内】（_check_extents），外加模块内
  符号/vtable/AOB 的游标消耗守恒；不检查上面的相邻等式。


================================================================================
压缩信封（只有一种，"C6XC" + LZMA1）
================================================================================
    b"C6XC" + uint32 algo(=1, LZMA1) + uint32 original_size + payload
    payload = .lzma 头（13B: 5B props + 8B 原始大小）+ LZMA1 流

  运行时 DllLoaderRuntime/SymbolMatch.cpp 的 DecompressSidecar 用
  third-party/lzma/LzmaDec 解同一条流；裸 blob（以 "C6SD" 开头）不需要信封。
  LZMA1 参数必须与 runtime 一致：props 随 .lzma 头一起写，解码端直接读头。
    preset = 9 | PRESET_EXTREME, dict = 16MB, lc=3, lp=0, pb=2
  （dict 16MB 是 44MB 容器的拐点；再大只省 0.5%。）
  实测 44.3 MB 容器（3 模块）→ 3,991,784 B（9.0%）。

  compress 只保留 LZMA1 这一条路径（运行时也只认这一种信封，见上）。


================================================================================
JSON 结构（由 tools/gen_symdb_json.py 产出）
================================================================================
{
  "version": 1,
  "baseSizeOfImage": "0x...",
  "pdataCount": N,
  "symbols": [
     {"demangled": "...", "mangled": "...", "rva": "0x...", "kind": "function", "size": N},
     {"demangled": "...::vftable", "mangled": "??_7...6B@", "rva": "0x...",
      "kind": "vtable", "slotCount": N, "slots": [{"offset":0,"funcRva":"0x..."}, ...]}
  ]
}
  本脚本只消费这个结构，不产生它。



================================================================================
aob 子命令规则（生成/核对 exe 域 loader 目标的 AOB，供 HookInfo/HookInfoExe 使用）
================================================================================
  * 函数目标：以容器里该变体模块的 mask 指纹（0xFF 必配 / 0x00 通配）为起点，
    命中不唯一就逐字节向函数体内扩，直到唯一。
    扩到整个函数仍不唯一（同码兄弟函数）时，本工具【不再】给出「第几个命中」——
    升序位置在游戏重排后会失效。多命中目标由加载期 AOB 联立消歧：
    HookInfo.anchorAob（解出注册点写入的全局，候选按全局比对）或 viceAob
    （候选解出的目标处定点比对）。本工具只负责报告主 AOB 与命中表。
  * 数据槽：AOB 由人工用 | 分段、xx xx xx xx 标 disp32；
    本工具用 capstone 校验「每段正好是完整指令」「含 xx 的段内恰好一组 xx」
    「D+4<=E」，再扫 exe 确认目标命中，并打印解出的全局地址。
  退出码 0 = 全部可用；1 = 有需要人工处理的目标。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
import re
import shutil
import struct
import time
import subprocess
import sys
import tempfile
from pathlib import Path

import pefile


HERE = os.path.dirname(os.path.abspath(__file__))


def find_buildcalc(explicit=None):
    """Locate source-built native buildcalc executable."""
    if explicit:
        return explicit if os.path.isfile(explicit) else None
    env_p = os.environ.get("CIV6_BUILDCALC")
    if env_p and os.path.isfile(env_p):
        return env_p
    repo = os.path.dirname(HERE)
    parent = os.path.dirname(repo)
    for d in (
        os.path.join(repo, "build", "tools"),
        os.path.join(parent, "build", "Civ6DllLoader-tools", "tools"),
        HERE,
    ):
        cand = os.path.join(d, "buildcalc")
        if os.path.isfile(cand):
            return cand
    return shutil.which("buildcalc")
ROOT = os.path.dirname(HERE)

# 去 DRM 的 exe 会删掉末节的 .bind 段（SecVR 遗留段），SizeOfImage 随之变小而 TDS/pdata 不变。
# sidecar 里的 baseSizeOfImage 统一记"剥掉它之后"的值，两端（此处与运行时的
# NormalizedSizeOfImage）用同一套规则。只认 .bind，避免误伤 GameCore 末尾的 .reloc。
DRM_SECTION = b".bind"
# 运行时内嵌资源（Sidecar.rc 的 102 RCDATA）
RUNTIME_XP = os.path.join(ROOT, "DllLoaderRuntime", "Civ6DllLoader.symdb.bin.xp")

# ---------------------------------------------------------------- 容器 ("C6SD")
MAGIC = b"C6SD"
VERSION = 4   # 4: AOB 条目再追加 u64 fullHash（全函数体归一化哈希，加分项）
CTR_HDR = 32            # 容器头
DESC = 64               # ModuleDesc
ALIGN = 8               # 所有段 8B 对齐
PDATA_ENTRY = 16        # <IIQ>
SYMBOL_ENTRY = 32       # <III BHB Q II>
VTABLE_SLOT = 8         # <II>
MAX_AOB = 64            # 每个函数 AOB 最大存 64 字节

IMAGE_NAMES = {1: "ExeDx11", 2: "ExeDx12", 3: "GameCoreBase",
               4: "GameCoreXP1", 5: "GameCoreXP2"}

# build_module 实际消费的 JSON 结构（symbols/vtables）。version 只是生产者标签：
# 仓库里的 GameCore.symdb.json = 2，两个 exe JSON = 4 —— 三者结构完全一致。
# 保留校验是为了挡住手改坏的输入；version 始终只是标签（项目从未发布过，不做版本兼容分支），
# 未知值硬失败。
JSON_SCHEMA_VERSIONS = (1, 2, 4)

# ---------------------------------------------------------------- 信封 ("C6XC")
XP_MAGIC = b"C6XC"
TAG_LZMA = 1
LZMA_DICT_SIZE = 16 << 20
LZMA_LC, LZMA_LP, LZMA_PB = 3, 0, 2
LZMA_FILTERS = [{
    "id": lzma.FILTER_LZMA1,
    "preset": 9 | lzma.PRESET_EXTREME,
    "dict_size": LZMA_DICT_SIZE,
    "lc": LZMA_LC, "lp": LZMA_LP, "pb": LZMA_PB,
}]



def align8(x: int) -> int:
    return x + ((ALIGN - (x % ALIGN)) % ALIGN)


def padding8(n: int) -> bytes:
    return bytes((ALIGN - (n % ALIGN)) % ALIGN)



# ============================================================================
# 三、module：JSON + 对应 PE -> 单模块 sidecar 容器
# ============================================================================

def fnv1a64(data):
    h = 0xcbf29ce484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h


def parse_pdata(pe):
    exc = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    n = exc.Size // 12
    raw = pe.get_data(exc.VirtualAddress, exc.Size)
    out = []
    for i in range(n):
        b, e, u = struct.unpack_from("<III", raw, i * 12)
        hdr = pe.get_data(u, 4)
        out.append((b, e - b, u, hdr[1]))
    return out


def unwind_hash(pe, unwind_rva):
    hdr = pe.get_data(unwind_rva, 4)
    cnt = hdr[2]
    ln = 4 + 2 * cnt + (cnt & 1) * 2
    return fnv1a64(pe.get_data(unwind_rva, ln))


def chain_primary(pe, by_unwind, begin, depth=8):
    """沿 UNW_FLAG_CHAININFO 把分块起点回溯到函数主入口。

    与运行时 SymbolMatch::ChainPrimaryRva 同规则：UNWIND_INFO 头 offset 0 的
    高 5 位含 UNW_FLAG_CHAININFO(0x4)，其后对齐位置的 RUNTIME_FUNCTION 指向
    同函数的前一段/主入口。
    """
    for _ in range(depth):
        u = by_unwind.get(begin)
        if u is None:
            return begin
        h = pe.get_data(u, 4)
        if len(h) < 4:
            return begin
        if not ((h[0] >> 3) & 0x4):
            return begin
        cnt = h[2]
        off = u + 4 + 2 * cnt + (2 if cnt & 1 else 0)
        rf = pe.get_data(off, 12)
        if len(rf) < 12:
            return begin
        nb = int.from_bytes(rf[0:4], "little")
        if nb == begin or nb not in by_unwind:
            return begin
        begin = nb
    return begin


def uniq_lens_via_helper(pe_path, rvas, sizes):
    """调 C++ helper 算最短唯一前缀长度；helper 缺失或数量不符时返回 None。

    实测（DX11，60,587 个函数）：Python 版约 131 秒（瓶颈是 capstone 逐指令的
    detail 解包），C++ 版在 3 秒量级。
    """
    helper = find_buildcalc()
    if not helper:
        return None
    fd1, inp = tempfile.mkstemp(suffix=".bin"); os.close(fd1)
    fd2, outp = tempfile.mkstemp(suffix=".bin"); os.close(fd2)
    try:
        with open(inp, "wb") as f:
            f.write(struct.pack("<I", len(rvas)))
            for r, sz in zip(rvas, sizes):
                f.write(struct.pack("<II", int(r), int(sz)))
        r = subprocess.run([helper, "uniqlen", pe_path, inp, outp],
                           capture_output=True, text=True, timeout=1800)
        if r.returncode != 0:
            raise RuntimeError("uniqlen helper failed: {}".format(r.stderr.strip()[:200]))
        data = open(outp, "rb").read()
        if len(data) < 4:
            raise RuntimeError("uniqlen helper output truncated")
        cnt = struct.unpack_from("<I", data, 0)[0]
        if cnt != len(rvas):
            raise RuntimeError("uniqlen count mismatch")
        return list(data[4:4 + cnt])
    finally:
        os.unlink(inp)
        os.unlink(outp)


def compute_uniq_lens(pe_path, records, max_len=64):
    """每个函数的最短唯一前缀长度（含通配的模式在 .text 里只匹配 1 处）。

    与 aobgen 的"最短唯一前缀"同口径：从函数头起逐步加长，全局只命中一处就停，
    上限 max_len。返回值按 records 顺序；0 表示扩到上限仍不唯一（加载端回退固定窗口）。

    实现（避免 6 万次全盘扫描）：对 .text 建 8 字节窗口索引；对每个函数取其 mask 里
    最长的连续必配段，用该段前 8 字节查出候选位置，再逐字节往后扩、过滤候选，
    直到只剩一个（=唯一）或到达上限。
    """
    import numpy as np
    import aobgen
    try:
        aimg = aobgen.PEImage(pe_path)
    except Exception:
        return [0] * len(records)
    dec = aobgen.Decoder()
    text = aimg.text
    total = len(text)
    if total < 16:
        return [0] * len(records)
    arr = np.frombuffer(text, dtype=np.uint8)
    win = np.lib.stride_tricks.sliding_window_view(arr, 8).copy().view(np.uint64).ravel()
    order = np.argsort(win, kind="stable")
    sorted_win = win[order]

    out = []
    for rva, body in records:
        mb, mm = bytearray(), bytearray()
        for insn in dec.md.disasm(bytes(body), rva):
            mb += insn.bytes
            mm += bytes(aobgen.instruction_mask(
                insn, aimg, (rva, rva + len(body))))
            if len(mb) >= max_len:
                break
        if len(mb) < 8:
            out.append(0); continue
        # 最长连续必配段（用它当种子：通配字节当不了键）
        best_s = best_l = 0
        i = 0
        while i < len(mm):
            if mm[i]:
                j = i
                while j < len(mm) and mm[j]:
                    j += 1
                if j - i > best_l:
                    best_s, best_l = i, j - i
                i = j
            else:
                i += 1
        if best_l < 8:
            out.append(0); continue
        seed = bytes(mb[best_s:best_s + 8])
        key = np.frombuffer(seed, dtype=np.uint64)[0]
        lo = int(np.searchsorted(sorted_win, key, side="left"))
        hi = int(np.searchsorted(sorted_win, key, side="right"))
        # 候选 = 种子命中的位置，换算成"函数头"位置
        cands = [int(c) - best_s for c in order[lo:hi]]
        cands = [c for c in cands if c >= 0 and c + len(mm) <= total]
        if not cands:
            out.append(0); continue
        # 候选多的时候，先用**整段必配模式**做一次 C 级切片过滤。
        # 原来是一个字节一个字节地列表推导过滤，常见种子有几万个候选位置，
        # 6 万个函数 × 数十候选 × 数十字节 = 上亿次解释器操作，实测占单模块 130 秒。
        # 连续必配段压成若干片，每片一次 text.startswith，几乎立刻塌到个位数。
        if len(cands) > 64:
            segs = []
            i2 = 0
            while i2 < len(mm):
                if mm[i2]:
                    j2 = i2
                    while j2 < len(mm) and mm[j2]:
                        j2 += 1
                    segs.append((i2, bytes(mb[i2:j2])))
                    i2 = j2
                else:
                    i2 += 1
            if segs:
                cands = [c for c in cands
                         if all(text.startswith(seg, c + s0) for s0, seg in segs)]
                if not cands:
                    out.append(0); continue
                if len(cands) == 1:
                    # 整个必配模式只有它匹配：取满窗口作为唯一前缀长度
                    out.append(min(len(mm), max_len))
                    continue
        # 从种子末尾继续逐字节扩，过滤候选，直到唯一
        k = best_s + 8
        uniq = None
        while True:
            if len(cands) == 1:
                uniq = k
                break
            if k >= len(mm) or k >= max_len:
                break
            if mm[k]:
                cands = [c for c in cands if text[c + k] == mb[k]]
            k += 1
        if uniq is None and len(cands) == 1:
            uniq = min(k, max_len)
        out.append(min(uniq, max_len) if uniq else 0)
    return out


def vices_via_helper(pe_path, rvas, sizes, helper_path=None):
    """调 C++ helper 算 vices（与 compute_vices 同规则，速度快两个数量级）。

    实测 Python 版三模块合计约 247 秒，C++ 版在秒级。helper 不在时返回 None，
    调用方回退到 Python 实现。helper_path 省略时用 tools/buildcalc.exe。
    """
    helper = find_buildcalc(helper_path)
    if not helper:
        return None
    fd1, inp = tempfile.mkstemp(suffix=".bin"); os.close(fd1)
    fd2, outp = tempfile.mkstemp(suffix=".bin"); os.close(fd2)
    try:
        _tw = time.time()
        with open(inp, "wb") as f:
            f.write(struct.pack("<I", len(rvas)))
            for r, sz in zip(rvas, sizes):
                f.write(struct.pack("<II", int(r), int(sz)))
        print("        [dbg] 写输入 %.2fs" % (time.time() - _tw))
        _t0 = time.time()
        r = subprocess.run([helper, "vices", pe_path, inp, outp],
                           capture_output=True, text=True, timeout=1800)
        print("      [dbg] helper 用时 %.2fs, 函数 %d, 总字节 %d" % (
            time.time() - _t0, len(rvas), sum(sizes)))
        if r.returncode != 0:
            raise RuntimeError("aobmeta helper failed: {}".format(r.stderr.strip()[:200]))
        _tr = time.time()
        data = open(outp, "rb").read()
        print("        [dbg] 读输出 %.2fs, %d B" % (time.time() - _tr, len(data)))
        if len(data) < 4:
            raise RuntimeError("aobmeta helper output truncated")
        cnt = struct.unpack_from("<I", data, 0)[0]
        if cnt != len(rvas):
            raise RuntimeError("aobmeta count mismatch")
        pos = 4
        _tp = time.time()
        out = []
        for _ in range(cnt):
            n = struct.unpack_from("<I", data, pos)[0]; pos += 4
            lst = []
            for _k in range(n):
                ci, cidx = struct.unpack_from("<II", data, pos); pos += 8
                lst.append((ci, cidx))
            out.append(lst)
        print("        [dbg] 解析输出 %.2fs, %d 个函数" % (time.time() - _tp, cnt))
        return out
    finally:
        os.unlink(inp)
        os.unlink(outp)


def compute_vices(pe_path, records, func_index, max_len=None):
    """每个函数【整个函数体内】的直接 call 列表：[(callIndex, calleeFuncIndex)]。

    callIndex 是这个扫描范围内第几条 E8（1 起），calleeFuncIndex 指向 func_syms 的顺序，
    也就是 AOB 段里那一条——不重复存 AOB。目标不在符号表里的 call 直接跳过。

    扫描窗口是**整个函数体**（max_len=None），不是前 64 字节：vice 是"这个函数调用了谁"
    的完整证据，只取前缀会让大部分函数一条 vice 都没有，判据形同虚设。
    运行时的 VerifyVices 本来就把候选函数整段扫一遍（begin..end），两边口径一致。
    """
    import aobgen
    try:
        aimg = aobgen.PEImage(pe_path)
    except Exception:
        return [[] for _ in records]
    dec = aobgen.Decoder()
    out = []
    for rva, body in records:
        vices = []
        ci = 0
        scan = body if max_len is None else body[:max_len]
        # 先用 C 级 find 判有没有 E8：没有就整个函数跳过，一条都不用解；
        # 有就只解到"最后一条 0xE8 所在指令"结束（指令最长 15 字节，留 16 字节
        # 余量）——后面那段不可能再有 call，白解。全函数体扫描下这是主要的省时间点。
        if scan.find(b"\xE8") < 0 and scan.find(b"\x8D") < 0:
            out.append(vices)
            continue
        cut = min(len(scan), max(scan.rfind(b"\xE8"), scan.rfind(b"\x8D")) + 16)
        li = 0
        for insn in dec.md.disasm(bytes(scan[:cut]), rva):
            if len(insn.bytes) == 5 and insn.bytes[0] == 0xE8:
                rel = int.from_bytes(insn.bytes[1:5], "little", signed=True)
                tgt = insn.address + 5 + rel
                ci += 1
                idx = func_index.get(tgt)
                if idx is not None:
                    vices.append((ci, idx))
                continue
            # lea reg, [rip+disp]：取函数地址。序号单独记，最高位标记。
            if (insn.mnemonic == "lea" and len(insn.operands) == 2
                    and "[rip" in insn.op_str and insn.address is not None):
                try:
                    tgt = insn.operands[1].mem.disp + insn.address + insn.size
                except Exception:
                    continue
                li += 1
                idx = func_index.get(tgt)
                if idx is not None:
                    vices.append((li | 0x80000000, idx))
        out.append(vices)
    return out


def window_offsets_via_helper(pe_path, rvas, sizes, uniq_lens):
    """调 C++ helper 算滑窗偏移；helper 缺失时返回 None。

    实测 20000 个函数 1.94 秒（Python 版 12.96 秒），与 Python 版 0 处不符。
    """
    helper = find_buildcalc()
    if not helper:
        return None
    fd1, inp = tempfile.mkstemp(suffix=".bin"); os.close(fd1)
    fd2, outp = tempfile.mkstemp(suffix=".bin"); os.close(fd2)
    try:
        with open(inp, "wb") as f:
            f.write(struct.pack("<I", len(rvas)))
            for r, sz, ul in zip(rvas, sizes, uniq_lens):
                f.write(struct.pack("<III", int(r), int(sz), int(ul)))
        r = subprocess.run([helper, "window", pe_path, inp, outp],
                           capture_output=True, text=True, timeout=1800)
        if r.returncode != 0:
            raise RuntimeError("window helper failed: {}".format(r.stderr.strip()[:200]))
        data = open(outp, "rb").read()
        cnt = struct.unpack_from("<I", data, 0)[0]
        if cnt != len(rvas):
            raise RuntimeError("window helper count mismatch")
        return [struct.unpack_from("<H", data, 4 + i * 2)[0] for i in range(cnt)]
    finally:
        os.unlink(inp)
        os.unlink(outp)


def compute_window_offsets(pe_path, records, uniq_lens, win=64,
                           max_off=256, max_bnd=64, min_body=16, max_body=640):
    """给"函数头 64 字节不唯一"的函数找一个可唯一定位的滑窗偏移。

    对 uniq_lens[i] == 0 的函数（头部窗口扩到 64 也不唯一），沿**指令边界**向后滑动
    取 64 字节窗口，找到一个在旧 .text 里唯一命中的偏移就返回它；找不到返回 0
    （保持原来的头部窗口行为）。

    为什么这是安全的：窗口在**旧映像**里唯一，说明这 64 字节只对应这一个函数；
    运行时把候选函数起点加上同一个偏移去比对，命中即定身份，不需要减偏移再猜起点
    （那个做法在"头部被插入代码"时会落到错误起点，是早期方案的坑）。

    max_off / max_bnd 用来兜底：越往函数深处走，窗口越可能属于被内联/搬走的片段。

    实测（lua 重载族）：函数前 155 字节完全相同、之后才因类型不同分叉，
    原来的 max_bnd=4 只试到最前几个指令边界，全部落在相同区，滑窗恒失败。
    现在放宽到前 256 字节、最多 64 个边界，短函数(min_body=16)也参与。
    """
    import numpy as np
    import aobgen
    try:
        aimg = aobgen.PEImage(pe_path)
    except Exception:
        return [0] * len(records)
    dec = aobgen.Decoder()
    text = aimg.text
    if len(text) < 16:
        return [0] * len(records)
    arr = np.frombuffer(text, dtype=np.uint8)
    w = np.lib.stride_tricks.sliding_window_view(arr, 8).copy().view(np.uint64).ravel()
    order = np.argsort(w, kind="stable")
    srt = w[order]

    out = []
    for i, (rva, body) in enumerate(records):
        ul = uniq_lens[i] if (uniq_lens and i < len(uniq_lens)) else 0
        # 只处理"头部 64 字节不唯一"且函数够长的那批：短函数的窗口必然越界，
        # 而实测受益者也集中在 96~512 字节这一段，扩大范围只会拖慢构建。
        if ul != 0 or len(body) < min_body or len(body) > max_body:
            out.append(0)
            continue
        # 指令边界（函数内）
        bnds = []
        try:
            # 只解前 max_off+16 字节：capstone 的 detail=True 每条指令开销很可观，
            # 解整个函数体（几百条指令）纯属浪费——边界只需要头 max_off 以内的。
            for ins in dec.md.disasm(bytes(body[:max_off + 16]), rva):
                off = ins.address - rva
                if 0 < off <= max_off:
                    bnds.append(off)
                if len(bnds) >= max_bnd:
                    break
        except Exception:
            pass
        got = 0
        for o in bnds:
            seg = aimg.read(rva + o, win)
            if not seg or len(seg) < 32:
                break
            mb, mm = bytearray(), bytearray()
            for ins in dec.md.disasm(bytes(seg), rva + o):
                mb += ins.bytes
                mm += bytes(aobgen.instruction_mask(ins, aimg, (rva, rva + len(body))))
                if len(mb) >= win:
                    break
            if len(mb) < 32:
                continue
            # 最长连续必配段的前 8 字节当种子
            ks, kl, cur, cs = 0, 0, 0, 0
            for k in range(len(mm)):
                if mm[k] == 0xFF:
                    if cur == 0:
                        cs = k
                    cur += 1
                    if cur > kl:
                        ks, kl = cs, cur
                else:
                    cur = 0
            if kl < 8:
                continue
            # 必须传 np.uint64 标量：传 Python int 会让 numpy 退回慢速比较路径
            # （实测 30ms/次 vs 0.000ms/次，整个构建 95% 的时间曾经耗在这里）。
            key = np.uint64(int.from_bytes(bytes(mb[ks:ks + 8]), "little"))
            lo = int(np.searchsorted(srt, key, "left"))
            hi = int(np.searchsorted(srt, key, "right"))
            # 常见 8 字节种子（大量函数共享同一段序言）会命中成千上万个位置，
            # 逐个做全量必配位比对是纯浪费——这种窗口本来也不可能唯一，直接跳过。
            if hi - lo > 64:
                continue
            # 把必配位压成若干"连续段"，用 C 级切片比较，避免逐字节走解释器
            runs = []
            j = 0
            while j < len(mm):
                if mm[j] == 0xFF:
                    k0 = j
                    while j < len(mm) and mm[j] == 0xFF:
                        j += 1
                    runs.append((k0, bytes(mb[k0:j])))
                else:
                    j += 1
            cnt = 0
            for idx2 in order[lo:hi]:
                pos = int(idx2) - ks
                if pos < 0 or pos + len(mb) > len(text):
                    continue
                ok = True
                for s0, rb in runs:
                    if text[pos + s0:pos + s0 + len(rb)] != rb:
                        ok = False
                        break
                if ok:
                    cnt += 1
                    if cnt > 1:
                        break
            if cnt == 1:
                got = o
                break
        out.append(got)
    return out


def aob_via_helper(pe_path, pairs):
    """调 C++ helper 生成 (body, mask)；helper 缺失时返回 None。

    pairs = [(rva, ln)]，与 run_aob 的 records 同序同源。
    实测 5000 个函数 0.03 秒，与 aobgen.instruction_mask 逐字节一致。
    """
    helper = find_buildcalc()
    if not helper:
        return None
    fd1, inp = tempfile.mkstemp(suffix=".bin"); os.close(fd1)
    fd2, outp = tempfile.mkstemp(suffix=".bin"); os.close(fd2)
    try:
        with open(inp, "wb") as f:
            f.write(struct.pack("<I", len(pairs)))
            for r, l, fe in pairs:
                f.write(struct.pack("<III", int(r), int(l), int(fe)))
        r = subprocess.run([helper, "aob", pe_path, inp, outp],
                           capture_output=True, text=True, timeout=1800)
        if r.returncode != 0:
            raise RuntimeError("aob helper failed: {}".format(r.stderr.strip()[:200]))
        data = open(outp, "rb").read()
        cnt = struct.unpack_from("<I", data, 0)[0]
        if cnt != len(pairs):
            raise RuntimeError("aob helper count mismatch")
        pos = 4
        out = []
        for _ in range(cnt):
            n = struct.unpack_from("<I", data, pos)[0]; pos += 4
            body = data[pos:pos + n]; pos += n
            mask = data[pos:pos + n]; pos += n
            out.append((bytearray(body), bytearray(mask)))
        return out
    finally:
        os.unlink(inp)
        os.unlink(outp)


def full_hashes_via_helper(pe_path, rvas, sizes):
    """调 helper 算全函数体归一化哈希；helper 缺失返回 None。"""
    helper = find_buildcalc()
    if not pe_path or not helper:
        return None
    fd1, inp = tempfile.mkstemp(suffix='.bin'); os.close(fd1)
    fd2, outp = tempfile.mkstemp(suffix='.bin'); os.close(fd2)
    try:
        with open(inp, 'wb') as f:
            f.write(struct.pack('<I', len(rvas)))
            for r, sz in zip(rvas, sizes):
                f.write(struct.pack('<II', int(r), int(sz)))
        r = subprocess.run([helper, 'fullhash', pe_path, inp, outp],
                           capture_output=True, text=True, timeout=1800)
        if r.returncode != 0:
            return None
        data = open(outp, 'rb').read()
        if len(data) < 4:
            return None
        cnt = struct.unpack_from('<I', data, 0)[0]
        if cnt != len(rvas):
            return None
        return list(struct.unpack_from('<%dQ' % cnt, data, 4))
    finally:
        os.unlink(inp)
        os.unlink(outp)


def run_aob(records, pe=None, pe_path=None, uniq_lens=None, vices=None,
            window_offsets=None, full_hashes=None):
    """用 tools/aobgen.py 的 mask 策略生成 AOB 块（容器格式不变）。

    mask 规则（与运行时 ResolveByPattern 的 ?? 语义一一对应）：
      * 跳出函数体的分支与调用      -> 通配（目标在别的函数里，随排布漂移）
      * 函数体内部的分支           -> 保留（相对偏移随函数一起搬家）
      * RIP 相对的 disp            -> 通配（数据段搬家就变）
      * disp32 >= 数据段起始 RVA   -> 通配（[reg+reg+绝对地址] 的数据表索引；
                                      结构体偏移跨不过 16MB 的 .text，不会误伤）
      * 负 disp / movabs imm64     -> 通配（符号扩展值不可能是数据地址）
    其余字节保持必配，包括 [rcx+0x80]、[rbx+0x30] 这类结构体字段偏移。
    """
    try:
        import aobgen
    except ImportError:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import aobgen

    dec = aobgen.Decoder()
    # 这里的 pe 是 pefile.PE（symdb 一贯用它），aobgen 需要的是自己的 PEImage。
    # 两者都只是"读段表 + 读字节"，包一层即可，不必把 pe_path 一路传下来。
    aimg = None
    if pe is not None:
        try:
            aimg = aobgen.PEImage(getattr(pe, "filepath", None) or pe_path)
        except Exception:
            aimg = None
    floor = aimg.data_section_floor() if aimg is not None else 0
    text_va = aimg.text_va if aimg is not None else 0
    # helper 的 aob 模式上限是 256（aobgen 需要略超 64），容器这边必须自己截到
    # MAX_AOB=64，否则 body 会变长、容器尺寸改变。
    # 窗口截到 MAX_AOB=64，但 funcEnd 必须是真实函数末尾（决定“分支是否跳出函数体”）。
    # 窗口起点 = 函数头 + windowOffset：body 必须和运行期的比对基准同源。
    # 之前这里一律从函数头取，但匹配置信在 begin+wo 处比对，导致 wo>0 的条目
    # 出现「函数没变反而匹配失败、头部多插了代码反而命中」的反向结果。
    def _win_start(i, rva):
        if window_offsets is None or i >= len(window_offsets):
            return rva, 0
        wo = max(0, int(window_offsets[i]))
        return rva + wo, wo

    _fast = (aob_via_helper(pe_path, [(_win_start(i, rva)[0],
                                       max(0, min(int(ln) - _win_start(i, rva)[1], MAX_AOB)),
                                       int(rva) + int(ln))
                                  for i, (rva, ln, _b) in enumerate(records)])
             if pe_path else None)
    out = bytearray()
    for rec_i, (rva, ln, body) in enumerate(records):
        _ws, _wo = _win_start(rec_i, rva)
        bs = min(int(ln) - _wo, MAX_AOB, len(body))
        if bs < 0:
            bs = 0
        if _wo:
            # 与 _fast 同源：窗口从函数头 +wo 开始
            body = pe.get_data(_ws, bs) if pe is not None else body[_wo:_wo + bs]
        body = body[:bs]
        # 容器里的 body 存的是【通配后的字节】（被 ?? 的位清零），
        # 通配位一律清零 —— 运行期只按 mask 比对，body 的通配位
        # 取什么值都不影响匹配，但两边必须同源，否则容器 diff 全是噪声。
        if _fast is not None and rec_i < len(_fast) and len(_fast[rec_i][0]) <= bs:
            # helper 会把被窗口截断的最后一条指令整条舍弃，所以长度可能小于 bs。
            body, mask = _fast[rec_i]
            mask = list(mask)
            bs = len(body)
        else:
            body = bytearray(body)
            mask = [0xFF] * bs
            off = 0
            for insn in dec.md.disasm(body, rva):
                if off + insn.size > bs:
                    break
                im = aobgen.instruction_mask(insn, aimg, (rva, rva + int(ln)))
                for k in range(insn.size):
                    mask[off + k] = im[k]
                    if not im[k]:
                        body[off + k] = 0
                off += insn.size
        # 反汇编没覆盖到的尾巴（数据/对齐填充）保持必配
        # bodySize 低 24 位是长度，高 8 位是"最短唯一前缀长度"（0=未算出，加载端回退）
        ul = 0
        if uniq_lens is not None and rec_i < len(uniq_lens):
            ul = max(0, min(255, int(uniq_lens[rec_i])))
        wo = 0
        if window_offsets is not None and rec_i < len(window_offsets):
            wo = max(0, min(65535, int(window_offsets[rec_i])))
        out += struct.pack("<I", bs | (ul << 24))
        out += struct.pack("<H", wo)          # 该 AOB 窗口相对函数起点的偏移
        fh = 0
        if full_hashes is not None and rec_i < len(full_hashes):
            fh = int(full_hashes[rec_i]) & 0xFFFFFFFFFFFFFFFF
        out += struct.pack("<Q", fh)         # 全函数体归一化哈希（加分项）
        out += bytes(body)
        out += bytes(mask)
        # vice 列表：{callIndex, calleeFuncIndex}，callee 的 AOB 不重复存，按索引引用
        vs = vices[rec_i] if (vices is not None and rec_i < len(vices)) else []
        out += struct.pack("<I", len(vs))
        for ci, idx in vs:
            out += struct.pack("<II", int(ci), int(idx))
    return bytes(out)


def run_headhash(helper, records, data_floor=0, image_size=0):
    """records: [(len, bytes, rva, func_begin, func_end)]。

     helper 的规则与 aobgen 对齐，需要函数边界与数据段下界才能判断
     "分支是否跳出函数体""disp32 是不是数据表索引""movabs 是否落在映像内"。
    """
    fd1, inp = tempfile.mkstemp(suffix=".bin"); os.close(fd1)
    try:
        with open(inp, "wb") as f:
            f.write(struct.pack("<II", int(data_floor), int(image_size)))
            for ln, b, rva, fb, fe in records:
                f.write(struct.pack("<IIII", ln, rva, fb, fe))
                f.write(b)
        r = subprocess.run([helper, "headhash", inp], capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            raise RuntimeError("normhash helper failed: {}".format(r.stderr.strip()[:200]))
        lines = [int(x, 16) for x in r.stdout.strip().splitlines() if x.strip()]
        if len(lines) != len(records):
            raise RuntimeError("normhash count mismatch: {} vs {}".format(len(lines), len(records)))
        return lines
    finally:
        os.unlink(inp)


def build_module(image_id, json_path, pe_path, bin_path, buildcalc):
    """JSON + PE -> 单模块容器（moduleCount=1，含 PE timestamp）。"""
    t_mod = time.time()
    print("[1/5] JSON ...")
    with open(json_path, "r", encoding="utf-8") as f:
        j = json.load(f)
    jver = int(j.get("version", 1))
    if jver not in JSON_SCHEMA_VERSIONS:
        raise ValueError("JSON version {} 未知（已知兼容 {}）".format(
            j.get("version"), JSON_SCHEMA_VERSIONS))
    if jver != 1:
        print("      note: JSON version = {}（已知兼容，按同一结构解析）".format(j.get("version")))
    sizeimg = int(j["baseSizeOfImage"], 16)
    symbols = j["symbols"]
    func_syms = [s for s in symbols if s["kind"] == "function"]
    vt_syms = [s for s in symbols if s["kind"] == "vtable"]
    print("      {} symbols ({} func + {} vt)".format(len(symbols), len(func_syms), len(vt_syms)))

    print("[2/5] DLL pdata ...")
    pe = pefile.PE(pe_path)
    timestamp = pe.FILE_HEADER.TimeDateStamp
    pdata = parse_pdata(pe)
    pdata_begins = {b: (s, u, p) for (b, s, u, p) in pdata}
    print("      {} entries".format(len(pdata)))

    print("[3/5] normHeadHash ...")
    # normHeadHash = 0 表示"无头 hash"（非 pdata 函数，或 SizeOfProlog <= 0），运行时按 != 0
    # 判定。**必须写 0，不要写 FNV 初值之类占位常量**：Fnv1a64 至少哈希 1 个字节，取不到初值，
    # 所以非 0 的值在运行时一律被当作真实 hash；填错会让这些条目进入头 hash 校验并在
    # SymbolMatch.cpp 的 mapping[oi] = kUnmatched 处抹掉本已正确的锚点。
    records, indices = [], []
    for idx, s in enumerate(func_syms):
        rva = int(s["rva"], 16)
        if rva in pdata_begins:
            ln = min(pdata_begins[rva][2], 32)          # [2] = SizeOfProlog
            if ln > 0:
                # func_end 必须用【整个函数】的长度（JSON 里的 size，已是 CHAININFO 折叠后的），
                # 不能用 .pdata 单条分块的长度、也不能用 SizeOfProlog：
                # 运行期用的是折叠后的 begin+size，两边口径不一致时，
                # 函数头里那条"跳到函数后半段"的分支一边被通配、一边被保留，哈希必然不同。
                # 实测这样会误撤 1.8% 的锚点。
                _sz = int(s.get("size") or pdata_begins[rva][0])
                _dbg = os.environ.get("CONTAINER_DBG_RVA")
                if _dbg and int(_dbg, 16) == rva:
                    print("      [dbg] rva=0x%X ln=%d fb=0x%X fe=0x%X pdata_size=%d prolog=%d bytes=%s"
                          % (rva, ln, rva, rva + _sz, pdata_begins[rva][0],
                             pdata_begins[rva][2], pe.get_data(rva, ln).hex(" ")))
                records.append((ln, pe.get_data(rva, ln), rva, rva, rva + _sz))
                indices.append(idx)
    _df = 0
    for _sec in pe.sections:
        if not (_sec.Characteristics & 0x20000000) and _sec.Misc_VirtualSize:
            if _df == 0 or _sec.VirtualAddress < _df:
                _df = _sec.VirtualAddress
    _iszm = pe.OPTIONAL_HEADER.SizeOfImage
    hashes = run_headhash(buildcalc, records, _df, _iszm)
    nhh = [0] * len(func_syms)
    for pos, idx in enumerate(indices):
        nhh[idx] = hashes[pos]
    print("      {} functions".format(len(func_syms)))

    print("[4/5] AOB ...")
    func_set = set(int(s["rva"], 16) for s in func_syms)
    func_by_rva = {int(s["rva"], 16): s for s in func_syms}

    def body_size_for(rva):
        lo, hi = 0, len(pdata) - 1
        i0 = None
        while lo <= hi:
            mid = (lo + hi) // 2
            b = pdata[mid][0]
            if b == rva:
                i0 = mid
                break
            elif b < rva:
                lo = mid + 1
            else:
                hi = mid - 1
        if i0 is None:
            return int(func_by_rva[rva]["size"])
        i1 = i0
        while i1 + 1 < len(pdata):
            if pdata[i1 + 1][0] in func_set:
                break
            i1 += 1
        return pdata[i1][0] + pdata[i1][1] - pdata[i0][0]

    aob_records = []
    uniq_input = []
    for s in func_syms:
        rva = int(s["rva"], 16)
        bs = body_size_for(rva)
        body = pe.get_data(rva, bs)
        aob_records.append((rva, bs, body))
        uniq_input.append((rva, body))
    _urvas = [int(s["rva"], 16) for s in func_syms]
    _usizes = [len(b) for (_r, b) in uniq_input]
    uniq_lens = uniq_lens_via_helper(pe_path, _urvas, _usizes)
    if uniq_lens is None:
        print("      [dbg] uniqlen helper 缺失，回退 Python")
        uniq_lens = compute_uniq_lens(pe_path, uniq_input)
    print("      uniq-len ... %.1fs" % (time.time() - t_mod))
    _t_v = time.time()
    func_index = {int(s["rva"], 16): i for i, s in enumerate(func_syms)}
    _rvas = [int(s["rva"], 16) for s in func_syms]
    _sizes = [len(b) for (_r, b) in uniq_input]
    vices = vices_via_helper(pe_path, _rvas, _sizes, buildcalc)
    if vices is None:
        print("      [dbg] helper 缺失，回退 Python 实现")
        vices = compute_vices(pe_path, uniq_input, func_index)
    print("      vices ... %.1fs" % (time.time() - t_mod))
    _wrvas = [int(s["rva"], 16) for s in func_syms]
    _wsizes = [len(b) for (_r, b) in uniq_input]
    win_offs = window_offsets_via_helper(pe_path, _wrvas, _wsizes, uniq_lens)
    if win_offs is None:
        print("      [dbg] window helper 缺失，回退 Python")
        win_offs = compute_window_offsets(pe_path, uniq_input, uniq_lens)
    _t_wo = time.time()
    print("      window-offset ... %.1fs" % (_t_wo - t_mod))
    n_win = sum(1 for x in win_offs if x)
    print("      window-offset: {} 个函数改用滑窗".format(n_win))
    _fh = full_hashes_via_helper(pe_path, [r for (r, _s, _b) in aob_records],
                                 [s2 for (_r, s2, _b) in aob_records])
    aob_blob = run_aob(aob_records, pe, pe_path, uniq_lens, vices, win_offs, _fh)
    print("      AOB {} bytes".format(len(aob_blob)))

    print("[5/5] packing ...")
    # 折叠 .pdata：一段 = 一个真实函数。带 UNW_FLAG_CHAININFO 的后续分块沿
    # unwind 链回到主入口，size 取到该函数最后一段末尾。与运行时
    # SymbolMatch::ParseNewPdata 的折叠规则必须完全一致。
    by_unw = {b: u for (b, _s, u, _p) in pdata}
    pr_rows = {}
    for (b, s, u, _p) in pdata:
        pr = chain_primary(pe, by_unw, b)
        end = b + s
        if pr not in pr_rows:
            pr_rows[pr] = [end, unwind_hash(pe, by_unw[pr])]
        elif end > pr_rows[pr][0]:
            pr_rows[pr][0] = end
    pdata_rows = [(b, v[0] - b, v[1]) for b, v in sorted(pr_rows.items())]
    print("      pdata: %d 个条目 -> %d 个函数" % (len(pdata), len(pdata_rows)))

    unique, off_map = [], {}

    def intern(s):
        if not s:
            return
        if s not in off_map:
            off_map[s] = None
            unique.append(s)

    for s in symbols:
        intern(s.get("demangled", ""))
        intern(s.get("mangled", ""))
    heap = bytearray(b"\x00")
    for s in unique:
        off_map[s] = len(heap)
        heap.extend(s.encode("utf-8") + b"\x00")
    heap_bytes = bytes(heap)

    slot_table = []
    for s in vt_syms:
        for sl in s.get("slots", []):
            off = int(sl["offset"])
            frva = int(sl["funcRva"], 16)
            slot_table.append((off, frva))
    slot_blob = struct.pack("<{}I".format(len(slot_table) * 2),
                            *[v for t in slot_table for v in t])

    # 容器布局：Header(CTR_HDR) + ModuleDesc(DESC) + 各段（ALIGN 对齐，offset 均为文件绝对偏移）
    data_off = CTR_HDR + DESC

    pdata_blob = bytearray()
    for b, s, u in pdata_rows:
        pdata_blob += struct.pack("<IIQ", b, s, u)

    symbol_blob = bytearray()
    func_idx = 0
    for s in symbols:
        d = off_map.get(s.get("demangled", ""), 0)
        m = off_map.get(s.get("mangled", ""), 0)
        rva = int(s["rva"], 16)
        if s["kind"] == "function":
            kind, slot_cnt, nh = 0, 0, nhh[func_idx]
            func_idx += 1
            fsize = int(s.get("size") or 0)
            if fsize < 0 or fsize > 0xFFFFFFFF:
                raise SystemExit("invalid function size for 0x%X: %d" % (rva, fsize))
        else:
            kind, slot_cnt, nh = 1, s.get("slotCount", 0), 0
            fsize = 0
        symbol_blob += struct.pack("<II", d, m)
        symbol_blob += struct.pack("<I", rva)
        # vtableSlotCount 为 16 位（<BHB>: kind, u16 count, u8 reserved）
        assert slot_cnt <= 0xFFFF, "vtable slot count too large"
        symbol_blob += struct.pack("<BHB", kind, slot_cnt, 0)
        symbol_blob += struct.pack("<Q", nh)
        # reserved2 = 旧函数 size（vtable 写 0）；reserved3 保留。
        symbol_blob += struct.pack("<II", fsize, 0)
    assert len(symbol_blob) == len(symbols) * SYMBOL_ENTRY

    blocks = bytearray()

    def append_block(blk):
        off = data_off + len(blocks)
        blocks.extend(blk)
        blocks.extend(padding8(len(blocks)))
        return off

    pd_off = append_block(bytes(pdata_blob))
    sy_off = append_block(bytes(symbol_blob))
    vt_off = append_block(bytes(slot_blob))
    heap_off = append_block(bytes(heap_bytes))
    aob_off = append_block(bytes(aob_blob))

    # ---- 字符串表 + 每函数按序 strRefs（可选段；JSON 里没有 strings 时 nStrings=0）----
    # strtab : <I nStrings> + 每个串 NUL 结尾（索引即 strRefs 里的值）
    # strrefs: 按 symbols 顺序，每条 <I nRefs> + nRefs × <I strIndex>
    # ModuleDesc 的 reserved[0..2] 存 strtab_off / nStrings / strrefs_off。
    str_list = j.get("strings", []) or []
    strtab = bytearray(struct.pack("<I", len(str_list)))
    for t in str_list:
        strtab += t.encode("utf-8", "surrogatepass") + b"\0"
    strrefs_blob = bytearray()
    n_with_refs = 0
    for s in symbols:
        refs = s.get("strRefs") or []
        strrefs_blob += struct.pack("<I", len(refs))
        for r in refs:
            strrefs_blob += struct.pack("<I", int(r))
        if refs:
            n_with_refs += 1
    st_off = append_block(bytes(strtab))
    sr_off = append_block(bytes(strrefs_blob))

    out = bytearray()
    out += MAGIC + struct.pack("<IIIIIII", VERSION, 1, CTR_HDR, DESC, data_off, 0, 0)
    assert len(out) == CTR_HDR
    out += struct.pack("<16I", image_id, sizeimg, timestamp,
                       pd_off, len(pdata_rows), sy_off, len(symbols),
                       vt_off, len(slot_table), heap_off, len(heap_bytes),
                       aob_off, len(aob_blob),
                       st_off, len(str_list), sr_off)
    assert len(out) == data_off
    out += blocks

    with open(bin_path, "wb") as f:
        f.write(out)
    print("      bin: {} bytes (container v1, image-id={})".format(len(out), image_id))
    print("      timestamp: 0x{:08X}".format(timestamp))
    print("      strings: {} 条（挂到 {} 个函数）".format(len(str_list), n_with_refs))
    print("      layout: data={} pd={} sy={} vt={} heap={} aob={} strtab={} strrefs={}".format(
        data_off, pd_off, sy_off, vt_off, heap_off, aob_off, st_off, sr_off))
    print("done.")
    return {"imageId": image_id, "size": len(out), "timestamp": timestamp,
            "symbols": len(symbols), "pdata": len(pdata_rows)}


def cmd_module(args) -> int:
    build_module(args.image_id, args.json, args.pe, args.bin, args.buildcalc)
    return 0



# ============================================================================
# 四、pack：多个单模块容器 -> 一个容器
# ============================================================================

def read_modules(path):
    """读一个容器，返回其中的模块列表（每个模块含各段字节）。"""
    d = open(path, "rb").read()
    if d[:4] != MAGIC:
        raise ValueError(path + " 不是 C6SD")
    ver, count, moff, msize, doff, flags, res = struct.unpack_from("<IIIIIII", d, 4)
    if ver != VERSION:
        raise ValueError("%s version=%d（期望 %d）" % (path, ver, VERSION))
    if not (1 <= count <= 8):
        raise ValueError("%s moduleCount=%d（期望 1..8）" % (path, count))
    if moff + msize > len(d) or msize < count * DESC:
        raise ValueError("%s 模块表越界（off=%d size=%d）" % (path, moff, msize))

    mods = []
    for i in range(count):
        f = struct.unpack_from("<16I", d, moff + i * DESC)
        (iid, sizeimg, stamp, pdo, pdc, syo, syc, vto, vtc, ho, hs, ao, asz) = f[:13]

        def blk(off, n, what):
            if off + n > len(d):
                raise ValueError("%s[%d] %s 越界（off=%d n=%d）" % (path, i, what, off, n))
            return d[off:off + n]

        mods.append({
            "path": path,
            "imageId": iid,
            "baseSizeOfImage": sizeimg,
            "baseTimeDateStamp": stamp,
            "pdata": blk(pdo, pdc * PDATA_ENTRY, "pdata"),
            "pdataCount": pdc,
            "symbols": blk(syo, syc * SYMBOL_ENTRY, "symbols"),
            "symbolCount": syc,
            "slots": blk(vto, vtc * VTABLE_SLOT, "vtable slots"),
            "slotCount": vtc,
            "heap": blk(ho, hs, "heap"),
            "heapSize": hs,
            "aob": blk(ao, asz, "aob"),
            "aobSize": asz,
            # 字符串段（reserved[0..2] 启用为 strtab_off / nStrings / strrefs_off）。
            # strtab 的实际长度 = strrefs_off - strtab_off（中间只有 8B 对齐填充），故整段搬运。
            "stringTableOffset": f[13],
            "stringCount": f[14],
            "strRefOffset": f[15],
            "strtab": (d[f[13]:f[15]] if f[13] and f[15] > f[13] and f[15] <= len(d) else b""),
            "strrefs": (d[f[15]:] if f[15] and f[15] < len(d) else b""),
        })
    return mods


def parse_module_spec(spec: str):
    """'--module [imageId:]path' -> (image_id|None, path)。

    只有 ':' 前是 1..2 位数字才当 imageId 前缀，避免吃掉 Windows 盘符（E:\...）。
    """
    head, sep, tail = spec.partition(":")
    if sep and 0 < len(head) <= 2 and head.isdigit():
        return int(head), tail
    return None, spec


def pack(out_path, module_specs):
    """module_specs: [(image_id|None, path), ...]，输出模块表按输入顺序拼接。"""
    mods = []
    for want, p in module_specs:
        got = read_modules(p)
        if want is not None:
            ids = [m["imageId"] for m in got]
            if want not in ids:
                raise ValueError("--module %d:%s 前缀与容器内的 imageId %s 不一致"
                                 % (want, p, ids))
        mods.extend(got)

    seen = set()
    for m in mods:
        if m["imageId"] in seen:
            raise ValueError("imageId %d 重复（%s）" % (m["imageId"], m["path"]))
        seen.add(m["imageId"])

    data_off = align8(CTR_HDR + DESC * len(mods))
    out = bytearray()
    out += MAGIC + struct.pack("<IIIIIII", VERSION, len(mods), CTR_HDR,
                               DESC * len(mods), data_off, 0, 0)
    assert len(out) == CTR_HDR

    table = bytearray()
    blocks = bytearray()

    def add_block(data):
        off = data_off + len(blocks)
        blocks.extend(data)
        blocks.extend(padding8(len(blocks)))
        return off

    for m in mods:
        m["pdataOffset"] = add_block(m["pdata"])
        m["symbolOffset"] = add_block(m["symbols"])
        m["vtableOffset"] = add_block(m["slots"])
        m["heapOffset"] = add_block(m["heap"])
        m["aobOffset"] = add_block(m["aob"])
        m["strtabOffset"] = add_block(m["strtab"]) if m["strtab"] else 0
        m["strrefsOffset"] = add_block(m["strrefs"]) if m["strtab"] else 0

    for m in mods:
        table += struct.pack(
            "<IIIIIIIIIIIIIIII",
            m["imageId"], m["baseSizeOfImage"], m["baseTimeDateStamp"],
            m["pdataOffset"], m["pdataCount"],
            m["symbolOffset"], m["symbolCount"],
            m["vtableOffset"], m["slotCount"],
            m["heapOffset"], m["heapSize"],
            m["aobOffset"], m["aobSize"],
            m["strtabOffset"], m["stringCount"], m["strrefsOffset"])
    assert len(table) == DESC * len(mods)

    out += table
    assert len(out) == data_off
    out += blocks
    with open(out_path, "wb") as f:
        f.write(out)
    print("packed: %s (%d 字节, %d 模块)" % (out_path, len(out), len(mods)))
    for m in mods:
        print("   image %d (%-12s) sizeOfImage=0x%X stamp=0x%08X "
              "pdata=%d symbols=%d slots=%d heap=%d aob=%d [%s]"
              % (m["imageId"], IMAGE_NAMES.get(m["imageId"], "?"),
                 m["baseSizeOfImage"], m["baseTimeDateStamp"],
                 m["pdataCount"], m["symbolCount"], m["slotCount"],
                 m["heapSize"], m["aobSize"], m["path"]))
    return len(out)


def list_pack(path):
    d = open(path, "rb").read()
    if d[:4] != MAGIC:
        print("不是 C6SD")
        return
    ver, count, moff, msize, doff, flags, res = struct.unpack_from("<IIIIIII", d, 4)
    print("C6SD version=%d modules=%d moduleTable=%d/%d dataOffset=%d flags=%d"
          % (ver, count, moff, msize, doff, flags))
    for i in range(count):
        o = moff + i * DESC
        (iid, sizeimg, stamp, pdo, pdc, syo, syc, vto, vtc, ho, hs, ao, asz,
         r1, r2, r3) = struct.unpack_from("<IIIIIIIIIIIIIIII", d, o)
        print("   [%d] image=%d (%-12s) sizeOfImage=0x%X stamp=0x%08X"
              % (i, iid, IMAGE_NAMES.get(iid, "?"), sizeimg, stamp))
        print("        pdata off=%d cnt=%d | symbol off=%d cnt=%d | vtable off=%d slots=%d | heap off=%d size=%d | aob off=%d size=%d"
              % (pdo, pdc, syo, syc, vto, vtc, ho, hs, ao, asz))


def cmd_pack(args) -> int:
    if args.list:
        list_pack(args.list)
        return 0
    if not args.out or not args.module:
        print("需要 --out 和至少一个 --module")
        return 1
    pack(args.out, [parse_module_spec(s) for s in args.module])
    return 0


# ============================================================================
# 五、compress：容器 -> "C6XC" + LZMA1 信封
# ============================================================================

def compress(data: bytes) -> bytes:
    # FORMAT_ALONE = .lzma（13B 头：5B props + 8B 原始大小）+ LZMA1 流
    return lzma.compress(data, format=lzma.FORMAT_ALONE, filters=LZMA_FILTERS)


def decompress(payload: bytes) -> bytes:
    return lzma.decompress(payload, format=lzma.FORMAT_ALONE)


def parse_envelope(blob: bytes):
    """-> (orig_size, payload)"""
    if blob[:4] != XP_MAGIC:
        raise RuntimeError("不是 C6XC 信封")
    tag = int.from_bytes(blob[4:8], "little")
    if tag != TAG_LZMA:
        raise RuntimeError(f"unknown algo tag {tag}")
    orig = int.from_bytes(blob[8:12], "little")
    return orig, blob[12:]


def compress_file(src, dst) -> int:
    src, dst = Path(src), Path(dst)
    if not src.is_file():
        print(f"ERROR: source not found: {src}")
        return 1

    data = src.read_bytes()
    if data[:4] != MAGIC:
        print(f"ERROR: {src.name} 不是 C6SD 容器")
        return 1
    orig = len(data)
    payload = compress(data)
    out = XP_MAGIC + TAG_LZMA.to_bytes(4, "little") + orig.to_bytes(4, "little") + payload
    dst.write_bytes(out)
    print(f"compressed: {src.name} ({orig} B) -> {dst.name} "
          f"({len(out)} B, {100.0 * len(out) / orig:.1f}%)")

    # 回读校验：走与运行时同一条解析路径
    back_orig, back_payload = parse_envelope(out)
    if back_orig != orig:
        print(f"roundtrip FAIL: envelope orig_size={back_orig} != {orig}")
        return 2
    back = decompress(back_payload)
    if back != data:
        print("roundtrip FAIL: payload mismatch")
        return 2
    print(f"roundtrip OK: SHA256 {hashlib.sha256(back).hexdigest()[:16]}")
    return 0


def cmd_compress(args) -> int:
    return compress_file(args.src, args.dst)



# ============================================================================
# 六、validate：按运行时同款解析校验 .bin / .xp
# ============================================================================

def decompress_xp(data: bytes) -> bytes:
    """C6XC + u32 algo(=1, LZMA1) + u32 original_size + payload -> 原始容器字节。"""
    if data[:4] != XP_MAGIC:
        raise RuntimeError("不是 C6XC 信封")
    tag = struct.unpack_from("<I", data, 4)[0]
    orig = struct.unpack_from("<I", data, 8)[0]
    if tag != TAG_LZMA:
        raise RuntimeError(f"unknown compress algo tag {tag}")
    out = lzma.decompress(data[12:], format=lzma.FORMAT_ALONE)
    if len(out) != orig:
        raise RuntimeError(f"size mismatch: {len(out)} != {orig}")
    return out


class Module:
    """一个模块的检查结果（已按容器范围校验）。"""

    def __init__(self, image_id, size_of_image, timestamp, pdata, symbols, slots,
                 heap, aob):
        self.image_id = image_id
        self.size_of_image = size_of_image
        self.timestamp = timestamp
        self.pdata = pdata          # list[(begin, size, unwind_hash)]
        self.symbols = symbols      # list[dict]
        self.slots = slots          # list[(slot_offset, slot_rva, name)]
        self.heap = heap            # bytes
        self.aob = aob              # list[(rva, body, mask)]


def _check_extents(name: str, off: int, count_bytes: int, size: int, errors: list) -> bool:
    if off + count_bytes > size:
        errors.append(f"{name}: extent [{off}, {off + count_bytes}) exceeds blob size {size}")
        return False
    return True


def parse_module(blob: bytes, f, errors: list, tag: str):
    """检查容器里的一个模块；返回 (Module, slots_used, aob_used) 或 None。"""
    (image_id, size_of_image, timestamp, pdata_off, pdata_count, sym_off, sym_count,
     vt_off, vt_slots, heap_off, heap_size, aob_off, aob_size) = f[:13]

    if not _check_extents("pdata", pdata_off, pdata_count * PDATA_ENTRY, len(blob), errors):
        return None
    if not _check_extents("symbols", sym_off, sym_count * SYMBOL_ENTRY, len(blob), errors):
        return None
    if not _check_extents("heap", heap_off, heap_size, len(blob), errors):
        return None
    if not _check_extents("vtable", vt_off, vt_slots * VTABLE_SLOT, len(blob), errors):
        return None
    if not _check_extents("aob", aob_off, aob_size, len(blob), errors):
        return None

    pdata = []
    for i in range(pdata_count):
        begin, size, unwind = struct.unpack_from("<IIQ", blob, pdata_off + i * PDATA_ENTRY)
        if size == 0:
            errors.append(f"{tag}: pdata[{i}]: zero size")
        pdata.append((begin, size, unwind))
    if pdata != sorted(pdata):
        errors.append(f"{tag}: pdata: not sorted by begin_rva")

    heap = blob[heap_off:heap_off + heap_size]

    def read_str(off: int) -> str:
        if off == 0 or off >= heap_size:
            return ""
        end = heap.find(b"\0", off)
        if end < 0:
            errors.append(f"{tag}: heap: name at {off} not NUL-terminated")
            return ""
        return heap[off:end].decode("utf-8", "replace")

    symbols = []
    symbols_seen = set()
    slots = []
    slot_cursor = 0
    aob_cursor = aob_off
    aob_entries = []
    aob_broken = False

    for i in range(sym_count):
        dem_off, man_off, old_rva, kind, slot_count, reserved, head_hash, r2, r3 = \
            struct.unpack_from("<IIIBHBQII", blob, sym_off + i * SYMBOL_ENTRY)
        if slot_count > 0xFFFF:
            errors.append(f"{tag}: symbol[{i}]: slotCount {slot_count} exceeds u16")
        name = read_str(dem_off) or read_str(man_off)
        if old_rva == 0 and name:
            errors.append(f"{tag}: symbol[{i}]: {name} has zero old_rva")
        if name and name in symbols_seen:
            errors.append(f"{tag}: symbol[{i}]: duplicate name {name}")
        symbols_seen.add(name)
        if kind not in (0, 1):
            errors.append(f"{tag}: symbol[{i}]: unknown kind {kind}")
        if kind == 1 and slot_count:
            for k in range(slot_count):
                if (slot_cursor + k) >= vt_slots:
                    errors.append(f"{tag}: symbol[{i}]: vtable slots overrun declared count")
                    break
                slot_off, slot_rva = struct.unpack_from(
                    "<II", blob, vt_off + (slot_cursor + k) * VTABLE_SLOT)
                slots.append((slot_off, slot_rva, name))
            slot_cursor += slot_count
        elif kind == 0 and aob_size and not aob_broken:
            if aob_cursor + 4 > aob_off + aob_size:
                errors.append(f"{tag}: aob: truncated bodySize for {name}")
                aob_broken = True
            else:
                packed = struct.unpack_from("<I", blob, aob_cursor)[0]
                aob_cursor += 4
                # v3 起 packed 之后紧跟 u16 windowOffset（滑窗位置）
                win_off = 0
                if aob_cursor + 2 <= aob_off + aob_size:
                    win_off = struct.unpack_from("<H", blob, aob_cursor)[0]
                    aob_cursor += 2
                # v4 起再跟一个 u64 fullHash（全函数体归一化哈希，加分项）
                if aob_cursor + 8 <= aob_off + aob_size:
                    aob_cursor += 8
                # 低 24 位长度，高 8 位最短唯一前缀长度（旧容器该位为 0）
                body_size = packed & 0x00FFFFFF
                span = body_size * 2
                if win_off and win_off + body_size > 0x10000:
                    errors.append(f"{tag}: aob[{name}]: windowOffset {win_off} 越界")
                if body_size > MAX_AOB:
                    errors.append(f"{tag}: aob[{name}]: bodySize {body_size} > {MAX_AOB}")
                if aob_cursor + span > aob_off + aob_size:
                    errors.append(f"{tag}: aob[{name}]: body out of range")
                    aob_broken = True
                else:
                    body = blob[aob_cursor:aob_cursor + body_size]
                    mask = blob[aob_cursor + body_size:aob_cursor + span]
                    aob_cursor += span
                    # vice 列表：<I nVices> + nVices × {callIndex, calleeFuncIndex}
                    if aob_cursor + 4 <= aob_off + aob_size:
                        n_vices = struct.unpack_from("<I", blob, aob_cursor)[0]
                        aob_cursor += 4
                        need = n_vices * 8
                        if aob_cursor + need <= aob_off + aob_size:
                            aob_cursor += need
                        else:
                            errors.append(f"{tag}: aob[{name}]: vice list out of range")
                            aob_broken = True
                    aob_entries.append((old_rva, body, mask))
        symbols.append(dict(index=i, name=name, old_rva=old_rva, kind=kind,
                            slot_count=slot_count, dem_off=dem_off, man_off=man_off,
                            head_hash=head_hash))
    if not aob_broken and aob_cursor != aob_off + aob_size:
        errors.append(f"{tag}: aob: table not fully consumed "
                      f"(cursor={aob_cursor} end={aob_off + aob_size})")

    return (Module(image_id, size_of_image, timestamp, pdata, symbols, slots,
                   heap, aob_entries), slot_cursor, aob_cursor - aob_off)


def parse_container(blob: bytes, errors: list, tag: str) -> list:
    if len(blob) < CTR_HDR:
        errors.append(f"{tag}: container too small")
        return []
    (magic, version, module_count, table_off, table_size, data_off, flags, reserved) = \
        struct.unpack_from("<4sIIIIIII", blob, 0)
    if magic != MAGIC:
        errors.append(f"{tag}: bad magic {magic!r}")
        return []
    if version != VERSION:
        errors.append(f"{tag}: unexpected version {version}")
        return []
    if not (1 <= module_count <= 8):
        errors.append(f"{tag}: bad moduleCount {module_count}")
        return []
    if table_size < module_count * DESC or table_off + table_size > len(blob):
        errors.append(f"{tag}: bad module table (off={table_off} size={table_size})")
        return []

    modules = []
    for i in range(module_count):
        f = struct.unpack_from("<16I", blob, table_off + i * DESC)
        image_id = f[0]
        name = IMAGE_NAMES.get(image_id, f"image{image_id}")
        print(f"  [{i}] {name}: SizeOfImage=0x{f[1]:X} TDS=0x{f[2]:08X} "
              f"pdata={f[4]} symbols={f[6]} vtableSlots={f[8]} "
              f"heap={f[10]} aob={f[12]}")
        if image_id not in IMAGE_NAMES:
            errors.append(f"{tag}: unknown imageId {image_id}")
        if f[1] == 0 or f[2] == 0:
            errors.append(f"{tag}/{name}: missing PE identity (SizeOfImage/TDS)")
        if f[13:] != (0, 0, 0):
            print(f"      note: reserved = {f[13:]} (expected 0)")
        res = parse_module(blob, f, errors, f"{tag}/{name}")
        if res is None:
            continue
        mod, slots_used, aob_used = res
        if slots_used != f[8]:
            errors.append(f"{tag}/{name}: slot array declared {f[8]} but symbols consume {slots_used}")
        if aob_used != f[12]:
            errors.append(f"{tag}/{name}: AOB declared {f[12]} but walked {aob_used}")
        modules.append((name, mod, slots_used, aob_used))
    return modules


def validate(path: Path) -> bool:
    raw = path.read_bytes()
    print(f"== {path.name} ({len(raw)} B)")
    errors: list = []
    blob = raw
    if not raw.startswith(MAGIC):
        try:
            blob = decompress_xp(raw)
            print(f"   C6XC/LZMA1 -> {len(blob)} B (magic {blob[:4]!r})")
        except Exception as exc:  # noqa: BLE001
            print(f"   FAIL: decompress: {exc}")
            return False
    if not blob.startswith(MAGIC):
        print("   FAIL: bad magic")
        return False

    modules = parse_container(blob, errors, path.name)
    for name, mod, slots, aob in modules:
        print(f"      {name}: pdata={len(mod.pdata)} symbols={len(mod.symbols)} "
              f"slots={slots} aob_entries={len(mod.aob)} heap={len(mod.heap)}")

    if errors:
        print(f"   FAIL ({len(errors)} problem(s)):")
        for e in errors[:40]:
            print(f"     - {e}")
        if len(errors) > 40:
            print(f"     ... and {len(errors) - 40} more")
        return False
    print("   OK")
    return True


def validate_files(paths) -> bool:
    ok = True
    for a in paths:
        path = Path(a)
        if not path.is_file():
            print(f"missing: {path}")
            ok = False
            continue
        ok = validate(path) and ok
    print("\nALL VALID" if ok else "\nVALIDATION FAILED")
    return ok


def cmd_validate(args) -> int:
    return 0 if validate_files(args.files) else 1



# ============================================================================
# 七、aob：从 pack.bin 的 mask 指纹生成/核对 loader 的 AOB 常量
# ============================================================================

# 函数目标：(名字, dx11 RVA, dx12 RVA)
# RVA 必须来自**当前这版**映像（与 tools/gen_symdb_json.py 用的同一份）。
# 游戏更新后这些值会全部失效，重新定位的步骤见 FUNC_TARGETS 的定位说明。
FUNC_TARGETS = [
    ("LoadDLL",          0xF7B10,  0xF8850),
    ("UnloadDLL",        0xF8430,  0xF9170),
    ("GetConfiguration", 0x100240, 0x100C00),
    ("GetRuleSet",       0x100DF0, 0x1017B0),
    ("LoadUI",           0x89CD0,  0x8ACB0),
    ("AllocLuaCtx",      0x798D0,  0x7A6A0),
    ("ChangeParent",     0x870C00, 0x873230),
    ("DestroyChild",     0x871840, 0x873E70),
    # AppLuaDBLibrary::Register(lua_State* L, lua_State* dbL)：每个 thread 都走
    # （CreateLuaThread / RegisterThreadLibraries 两条链路各调一次），第一个参数就是
    # 该 thread 的 lau_State，且 AOB 唯一、跨两变体通用。
    ("LuaDBRegister", 0x2A11E0, 0x2A29A0),
]

# 数据槽：(名字, AOB) —— | 分段，xx 标 disp32
DATA_SLOTS = [
    ("UIManager",
     "48 8B 0D xx xx xx xx | E8 ?? ?? ?? ?? 48 89 87 30 02 00 00"),
]

AOB_IMAGE_NAMES = {1: "ExeDx11", 2: "ExeDx12"}


def load_pack(path: Path):
    d = path.read_bytes()
    if d[:4] == XP_MAGIC:          # 允许直接喂部署后的 .xp（C6XC/LZMA1 信封）
        d = decompress_xp(d)
    if d[:4] != MAGIC or struct.unpack_from("<I", d, 4)[0] != VERSION:
        raise SystemExit(f"{path} 不是 C6SD v1 容器")
    count, moff = struct.unpack_from("<I", d, 8)[0], struct.unpack_from("<I", d, 12)[0]
    mods = {struct.unpack_from("<16I", d, moff + i * DESC)[0]:
            struct.unpack_from("<16I", d, moff + i * DESC) for i in range(count)}
    out = {}
    for img in (1, 2):
        f = mods[img]
        syo, syc, ao, aasz = f[5], f[6], f[11], f[12]
        order = []
        for i in range(syc):
            kind = struct.unpack_from("<IIIB", d, syo + i * SYMBOL_ENTRY)[3]
            if kind == 0:
                order.append(struct.unpack_from("<I", d, syo + i * SYMBOL_ENTRY + 8)[0])
        cur, end, ent = ao, ao + aasz, {}
        for rva in order:
            if cur + 4 > end:
                break
            bs = struct.unpack_from("<I", d, cur)[0]
            cur += 4
            if bs == 0 or cur + 2 * bs > end:
                break
            ent[rva] = (d[cur:cur + bs], d[cur + bs:cur + 2 * bs])
            cur += 2 * bs
        out[img] = ent
    return out


class Exe:
    def __init__(self, path: Path):
        self.pe = pefile.PE(str(path), fast_load=True)
        self.pe.parse_data_directories()
        self.data = path.read_bytes()
        self.secs = [(s.Name.rstrip(b"\0").decode(), s.VirtualAddress, s.Misc_VirtualSize,
                      s.SizeOfRawData, s.PointerToRawData) for s in self.pe.sections]
        for nm, va, vsz, rawsz, praw in self.secs:
            if nm == ".text":
                self.text, self.va = self.data[praw:praw + rawsz], va
        self.size = self.pe.OPTIONAL_HEADER.SizeOfImage

    def ro(self, rva, n):
        for nm, va, vsz, rawsz, praw in self.secs:
            if va <= rva < va + max(vsz, rawsz):
                o = praw + (rva - va)
                if o + n <= len(self.data):
                    return self.data[o:o + n]
        return None

    def section_of(self, rva):
        for nm, va, vsz, rawsz, praw in self.secs:
            if va <= rva < va + max(vsz, rawsz):
                return nm
        return None

    def func_size(self, rva):
        exc = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        raw = self.ro(exc.VirtualAddress, exc.Size)
        for i in range(exc.Size // 12):
            b, e, u = struct.unpack_from("<III", raw, i * 12)
            if b == rva:
                return e - b
        return 0

    def count(self, body: bytes, mask: list) -> list:
        """全部命中（升序）。"""
        best = (0, 0)
        i = 0
        while i < len(mask):
            if mask[i]:
                j = i
                while j < len(mask) and mask[j]:
                    j += 1
                if j - i > best[0]:
                    best = (j - i, i)
                i = j
            else:
                i += 1
        if best[0] < 3:
            return []
        seed = body[best[1]:best[1] + best[0]]
        out, s = [], 0
        while True:
            k = self.text.find(seed, s)
            if k < 0:
                break
            p = k - best[1]
            if p >= 0 and p + len(mask) <= len(self.text):
                if all((not mask[t]) or self.text[p + t] == body[t] for t in range(len(mask))):
                    out.append(self.va + p)
            s = k + 1
            if len(out) > 4000:
                break
        return sorted(out)


def pat_str(body: bytes, mask: list) -> str:
    return " ".join("??" if mask[i] == 0 else "%02X" % body[i] for i in range(len(mask)))


def gen_func_aob(exe: Exe, rva: int, finger):
    """-> (pattern 或 None, 升序命中表, 说明)"""
    body, mask = bytearray(finger[0]), list(finger[1])
    if len(mask) == 0:
        return None, [], "容器无该 RVA 的指纹"
    # 只在【已知的函数体内】向后扩，否则会把邻居函数的序言也烤进模式里。
    # 不在 .pdata 的 thunk（func_size 查不到）一律不外扩（多命中交给 anchorAob/viceAob 联立）：
    # 外扩出来的"唯一"一旦编译器换了填充/对齐就整条失效，得不偿失。
    fsz = exe.func_size(rva)
    limit = min(fsz, 512) if fsz else len(mask)
    hits = exe.count(bytes(body), mask)
    while len(hits) > 1 and len(mask) < limit:
        nb = exe.ro(rva + len(mask), 1)
        if nb is None:
            break
        body.append(nb[0])
        mask.append(0xFF)
        hits = exe.count(bytes(body), mask)
    if len(hits) == 1:
        return pat_str(bytes(body), mask), hits, "唯一"
    if rva in hits:
        where = ("函数长 %d" % fsz) if fsz else "函数不在 .pdata（thunk），不外扩"
        return (pat_str(bytes(body), mask), hits,
                "扩到 %d 字节仍 %d 处命中（%s）；多命中需在 HookInfo 配 anchorAob/viceAob"
                % (len(mask), len(hits), where))
    return None, hits, "目标不在命中表内（指纹与容器不一致？）"


def parse_marked(aob: str):
    """-> (flat_tokens, segs[(S,E,tokens)], D, S, E) 或抛 ValueError"""
    toks = aob.split()
    segs, cur, start, off = [], [], 0, 0
    for t in toks:
        if t == "|":
            segs.append((start, off, cur))
            start, cur = off, []
            continue
        if t not in ("??", "xx") and not all(c in "0123456789abcdefABCDEF" for c in t):
            raise ValueError(f"非法 token {t!r}")
        cur.append(t)
        off += 1
    segs.append((start, off, cur))
    xx_segs = [i for i, s in enumerate(segs) if "xx" in s[2]]
    if len(xx_segs) != 1:
        raise ValueError(f"含 xx 的段必须恰好一个（实际 {len(xx_segs)}）")
    si = xx_segs[0]
    S, E, segtoks = segs[si]
    groups = [i for i in range(len(segtoks) - 3) if segtoks[i:i + 4] == ["xx"] * 4]
    if len(groups) != 1:
        raise ValueError(f"目标段内 xx 组必须恰好一个（实际 {len(groups)}）")
    D = S + groups[0]
    if D + 4 > E:
        raise ValueError("xx 组越出目标段")
    flat = [t for t in toks if t != "|"]
    return flat, segs, D, S, E


def collect(pack, exes):
    """-> entries = [(name, r11, r12, {img: (pattern, hits, note)})]

    不再产生 index：多命中消歧改由加载期的 anchorAob / viceAob 联立（index 按"升序第几个"
    在游戏重排后会失效）。
    """
    entries, bad = [], 0
    for name, r11, r12 in FUNC_TARGETS:
        per = {}
        for img, rva in ((1, r11), (2, r12)):
            finger = pack[img].get(rva)
            if finger is None:
                per[img] = (None, [], "容器无该 RVA 的指纹")
                continue
            pat, hits, note = gen_func_aob(exes[img], rva, finger)
            per[img] = (pat, hits, note)
        entries.append((name, r11, r12, per))
    return entries


def verify(pack, exes) -> int:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64

    entries = collect(pack, exes)
    bad = 0
    print("== 函数目标（容器指纹起扩到唯一；仍多命中需在 HookInfo 配 anchorAob/viceAob 联立）")
    for name, r11, r12, per in entries:
        counts = [len(per[i][1]) for i in (1, 2)]
        usable = all(per[i][0] for i in (1, 2))
        consistent = counts[0] == counts[1]
        mark = "OK " if (usable and consistent) else "!! "
        if not (usable and consistent):
            bad += 1
        for img, rva in ((1, r11), (2, r12)):
            pat, hits, note = per[img]
            if not pat:
                print("  %s%-17s %-7s 0x%-8X %s" % (mark, name, AOB_IMAGE_NAMES[img], rva, note))
                continue
            print("  %s%-17s %-7s 0x%-8X %s" % (mark, name, AOB_IMAGE_NAMES[img], rva, note))
            if len(hits) > 1:
                print("        命中表: %s" % ["0x%X" % h for h in hits])
        if usable and not consistent:
            print("  !! %s 两变体的命中数不一致（%s）" % (name, counts))

    print()
    print("== 数据槽（| 分段 + xx=disp32；capstone 校验段=完整指令）")
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for name, aob in DATA_SLOTS:
        print("  %s" % name)
        try:
            flat, segs, D, S, E = parse_marked(aob)
        except ValueError as exc:
            print("     !! 格式非法：%s" % exc); bad += 1; continue
        print("     段: %s | 目标段 [%d,%d) 长 %d，D=%d" % ([(s[0], s[1]) for s in segs], S, E, E - S, D))
        for img, exe in exes.items():
            ok_seg = True
            for (sS, sE, stoks) in segs:
                raw = bytes(0x90 if t in ("??", "xx") else int(t, 16) for t in stoks)
                insns = list(md.disasm(raw, 0))
                if sum(i.size for i in insns) != sE - sS:
                    ok_seg = False
                    print("     !! %s 段 [%d,%d) 不是完整指令" % (AOB_IMAGE_NAMES[img], sS, sE))
            mask = [0 if t in ("??", "xx") else 0xFF for t in flat]
            body = bytes(0 if t in ("??", "xx") else int(t, 16) for t in flat)
            hits = exe.count(body, mask)
            if len(hits) != 1:
                print("     !! %s 命中 %d 处" % (AOB_IMAGE_NAMES[img], len(hits))); bad += 1; continue
            H = hits[0]
            disp = struct.unpack_from("<i", exe.text, H - exe.va + D)[0]
            tgt = H + E + disp
            sec = exe.section_of(tgt)
            ok = ok_seg and sec is not None
            if not ok:
                bad += 1
            print("     %s%s H=0x%-8X disp32=0x%08X -> 0x%X [%s]%s" % (
                "OK " if ok else "!! ", AOB_IMAGE_NAMES[img], H, disp & 0xFFFFFFFF, tgt, sec,
                "" if ok else "  （目标不在映像内/段非法）"))
    print()
    print("ALL OK" if bad == 0 else "有 %d 项需要人工处理" % bad)
    return 0 if bad == 0 else 1


def emit_cpp(pack, exes) -> int:
    entries = collect(pack, exes)
    lines = ["// ---- 本块由 tools/container.py aob --emit-cpp 生成；重建符号库/游戏更新后重新生成 ----", ""]
    emitted = {}

    def cname(name):
        return "kAob_" + name

    for name, r11, r12, per in entries:
        p1, p2 = per[1][0], per[2][0]
        if p1 and p2 and p1 == p2:
            key = cname(name)
            if key not in emitted:
                emitted[key] = p1
                lines.append('constexpr char %s[] = "%s";' % (key, p1))
        else:
            for img, suffix in ((1, "Dx11"), (2, "Dx12")):
                if per[img][0]:
                    key = "%s_%s" % (cname(name), suffix)
                    if key not in emitted:
                        emitted[key] = per[img][0]
                        lines.append('constexpr char %s[] = "%s";' % (key, per[img][0]))
    lines.append("")
    for name, r11, r12, per in entries:
        same = per[1][0] and per[2][0] and per[1][0] == per[2][0]

        def ref(img, suffix):
            if not per[img][0]:
                return None
            return cname(name) if same else "%s_%s" % (cname(name), suffix)

        def init(rva, img, suffix):
            r = ref(img, suffix)
            if not r:
                return "HookRva(0x%X)" % rva
            multi = len(per[img][1]) > 1
            return "HookRva(0x%X, %s)%s" % (
                rva, r, "" if not multi else "  /* 多命中：需配 anchorAob/viceAob 联立 */")

        lines.append("constexpr HookInfoExe kExe%s = { %s, %s };" % (
            name, init(r11, 1, "Dx11"), init(r12, 2, "Dx12")))
    lines.append("")
    lines.append('// 数据槽：| 分指令段，xx = disp32，用 ResolveDataByAob 解出全局地址')
    for name, aob in DATA_SLOTS:
        lines.append('constexpr char kAob_%s[] = "%s";' % (name, aob))
    print("\n".join(lines))
    return 0


def cmd_aob(xp, dx11, dx12, emit_cpp_flag=False) -> int:
    pack_data = load_pack(Path(xp))
    exes = {1: Exe(Path(dx11)), 2: Exe(Path(dx12))}
    if emit_cpp_flag:
        return emit_cpp(pack_data, exes)
    return verify(pack_data, exes)



# ============================================================================
# cmd_build：一条命令跑完 module x3 -> pack -> compress -> 原子部署
# ============================================================================

def publish_atomic(src, dst) -> None:
    """把【已验证】的候选原子替换到交付路径。

    顺序固定为：复制到目标目录下的临时文件 -> 校验副本 -> os.replace 原子换名。
    任一步失败时 dst 保持原内容，不会出现半截文件。
    """
    dst_dir = os.path.dirname(os.path.abspath(dst))
    os.makedirs(dst_dir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".publish-", suffix=".tmp", dir=dst_dir)
    os.close(fd)
    try:
        shutil.copyfile(src, tmp)
        h_src = hashlib.sha256(open(src, "rb").read()).hexdigest()
        h_tmp = hashlib.sha256(open(tmp, "rb").read()).hexdigest()
        if h_src != h_tmp:
            raise RuntimeError("发布前内容不一致：%s != %s" % (h_src, h_tmp))
        os.replace(tmp, dst)
        tmp = None
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def cmd_build(args) -> int:
    work = tempfile.mkdtemp(prefix="sidecar-")
    # 顺序沿用历史容器：1 (ExeDx11) -> 5 (GameCoreXP2) -> 2 (ExeDx12)。
    # 运行时按 imageId 查表（g_contexts[imageId]），顺序不影响语义，保持一致只为便于比对。
    mods = [
        (1, args.dx11_json, args.dx11_exe),
        (5, args.gamecore_json, args.gamecore_dll),
        (2, args.dx12_json, args.dx12_exe),
    ]
    try:
        bins = []
        for image_id, json_path, pe_path in mods:
            out = os.path.join(work, "m%d.bin" % image_id)
            print("== module %d" % image_id)
            build_module(image_id, json_path, pe_path, out, args.buildcalc)
            bins.append("%d:%s" % (image_id, out))

        pack_path = os.path.join(work, "pack.bin")
        print("== pack")
        pack(pack_path, [parse_module_spec(s) for s in bins])

        xp_path = pack_path + ".xp"
        print("== compress")
        if compress_file(pack_path, xp_path) != 0:
            return 1

        print("== validate")
        if not validate(Path(xp_path)):
            return 1

        print("== deploy")
        publish_atomic(xp_path, args.out)
        print("deploy -> %s (%d B)" % (os.path.abspath(args.out),
                                       os.path.getsize(args.out)))
    finally:
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
            print("== 清理中间产物")
        else:
            print("== 保留中间产物：%s" % work)
    print("done.")
    return 0


# ============================================================================
# 命令行入口
# ============================================================================

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="container.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="符号库 sidecar 容器构建：module / pack / compress / validate / aob / build",
        epilog="例：\n"
               "  container.py module --image-id 1 --json dx11.json --pe CivilizationVI.exe --bin dx11.bin\n"
               "  container.py pack --module 5:gc.bin --module 1:dx11.bin --module 2:dx12.bin --out pack.bin\n"
               "  container.py compress pack.bin pack.bin.xp\n"
               "  container.py validate pack.bin.xp\n"
               "  container.py aob --xp pack.bin.xp --dx11 CivilizationVI.exe --dx12 CivilizationVI_DX12.exe\n")
    sub = ap.add_subparsers(dest="cmd", metavar="<子命令>")

    # ---- module ----
    p = sub.add_parser("module", help="JSON + 对应 PE -> 单模块容器")
    p.add_argument("--image-id", type=int, required=True,
                   help="模块身份：1=ExeDx11, 2=ExeDx12, 5=GameCoreXP2")
    p.add_argument("--json", required=True, help="输入 symdb JSON")
    p.add_argument("--pe", required=True, help="对应的 PE（DLL 或 EXE）")
    p.add_argument("--bin", required=True, help="输出单模块容器")
    p.add_argument("--buildcalc", required=True,
                   help="buildcalc.exe（headhash/fullhash 都由它算）")
    p.set_defaults(func=cmd_module)

    # ---- pack ----
    p = sub.add_parser("pack", help="多个单模块容器 -> 一个容器")
    p.add_argument("--out", help="输出 pack.bin")
    p.add_argument("--module", action="append", default=[],
                   help="输入容器 [imageId:]path，可多次")
    p.add_argument("--list", help="只查：打印指定容器的模块表")
    p.set_defaults(func=cmd_pack)

    # ---- compress ----
    p = sub.add_parser("compress", help="pack.bin -> C6XC/LZMA1 信封")
    p.add_argument("src", help="输入 C6SD 容器")
    p.add_argument("dst", help="输出 .xp")
    p.set_defaults(func=cmd_compress)

    # ---- validate ----
    p = sub.add_parser("validate", help="按运行时同款解析校验")
    p.add_argument("files", nargs="+", help="一个或多个 .bin / .xp")
    p.set_defaults(func=cmd_validate)

    # ---- aob ----
    p = sub.add_parser("aob", help="生成/核对 loader 的 AOB 常量")
    p.add_argument("--xp", required=True, help="输入容器（.bin 或 .xp）")
    p.add_argument("--dx11", required=True, help="DX11 exe")
    p.add_argument("--dx12", required=True, help="DX12 exe")
    p.add_argument("--emit-cpp", action="store_true",
                   help="输出可直接粘进 LoaderHooks.cpp / UiInject.cpp 的常量块")
    p.set_defaults(func=lambda a: cmd_aob(a.xp, a.dx11, a.dx12, a.emit_cpp))

    # ---- build ----
    p = sub.add_parser("build", help="module x3 -> pack -> compress -> 原子部署")
    p.add_argument("--dx11-json", required=True)
    p.add_argument("--dx11-exe", required=True)
    p.add_argument("--dx12-json", required=True)
    p.add_argument("--dx12-exe", required=True)
    p.add_argument("--gamecore-json", required=True)
    p.add_argument("--gamecore-dll", required=True)
    p.add_argument("--out", required=True, help="部署目标（DllLoaderRuntime/*.xp）")
    p.add_argument("--buildcalc", required=True, help="buildcalc.exe（headhash 子命令）")
    p.add_argument("--keep", action="store_true", help="保留中间产物")
    p.set_defaults(func=cmd_build)

    return ap


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    except Exception:  # noqa: BLE001
        pass
    ap = build_parser()
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])
    if not getattr(args, "cmd", None):
        ap.print_help()
        return 1
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
