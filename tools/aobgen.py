#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""aobgen.py - 从 PE 生成/校验 AOB 特征码

四个子命令，对应 AOB 在运行时被消费的几种方式：

  site   命中处 + delta = 目标。给"按特征码定位一条指令再打补丁"用。
  data   | 分段 + xx xx xx xx，运行期从命中处现算 disp32 得到全局地址。
  check  核对现成的 AOB：命中数、能不能唯一定位、跨版本还认不认。
  decode 反汇编展示指令边界与逐字节 mask（排查用）。

mask 规则只看指令语义和 PE 段布局，没有任何"数值像地址就通配"的启发式：

  * 跳出函数体的分支与调用      -> 通配（目标在别的函数里，随代码排布漂移）
  * 函数体内部的分支           -> 保留（jcc、循环回边的 jmp 随函数一起搬家，
                                  相对偏移稳定，留着换判别力）
  * RIP 相对的 disp            -> 通配（恒 4 字节；capstone 对 66 C7 05 会报成 2）
  * 无基址的绝对 disp32        -> 通配（[rax*8+disp32] 是全局数组下标）
  * disp32 >= 数据段起始 RVA   -> 通配（结构体偏移跨不过 16MB 的 .text）
  * 其余 disp / imm            -> 保留（[rcx+0x80] 这类结构偏移是唯一性的主力）
  * movabs imm64               -> 仅指向本映像时通配（除法倒数魔数要保留）

窗口只在【已知的函数体内】向后扩（.pdata 给出边界）。越过函数末尾去凑唯一，
"唯一"就是靠编译器的填充长度和函数排布撑起来的 —— 换个版本填充一变整条失效，
比短一点配 index 靠不住得多。站点不在 .pdata 里（thunk / 跳板）时改为遇到
int3/nop 填充即停。

用法：
    python tools/aobgen.py site  --exe <PE> --rva 0x951945 0x940542
    python tools/aobgen.py data  --exe <PE> --slot UIManager=0x235F7C8
    python tools/aobgen.py check --exe <PE> --aob "48 8D 0D ?? ?? ?? ?? 48 8B 14 D1"
    python tools/aobgen.py check --exe <旧PE> --cross <新PE> \
        --aob "名字=AOB@index" --aob "另一条=AOB"

    # 直接产出一张 C++ 表（结构体名、数组名、字段与顺序都自己定）
    python tools/aobgen.py site --exe <PE> --rva 0x951945 0x940542 \
        --emit-cpp --struct MyAob --array kMyAobs --fields "aob index name" \
        --note "给 foo.cpp 用" --out MyAobs.h

路径不写死：--exe 优先，否则按 --game-dir / CIV6_GAME_DIR / 注册表 Steam 库 / 常见盘符找。
DX11/DX12 是两个不同的 PE，工具不区分 —— 想查哪个就用 --exe 指哪个。

退出码：0 = 全部成功；1 = 有目标不满足；2 = 用法或输入错误。
"""

from __future__ import annotations

import argparse
import bisect
import os
import re
import struct
import sys

import numpy as np

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

RUNTIME_MAX_TOKENS = 256
SITE_AOB_COMFORT = 64


class Fatal(Exception):
    """用法/输入错误：打印一句话后以 2 退出。"""

# ============================================================================
# 最小 PE 解析
# ============================================================================
class PEImage:
    __slots__ = ("path", "data", "image_base", "size_of_image", "timestamp",
                 "sections", "text", "text_va", "_dirs", "_data_floor", "_pdata",
                 "_pdata_folded")

    def __init__(self, path):
        self.path = os.path.abspath(path)
        with open(self.path, "rb") as f:
            self.data = f.read()
        d = self.data
        if d[:2] != b"MZ":
            raise Fatal("%s 不是 PE 文件" % path)
        e = struct.unpack_from("<I", d, 0x3C)[0]
        if d[e:e + 4] != b"PE\0\0":
            raise Fatal("%s 缺少 PE 签名" % path)
        fh = e + 4
        self.timestamp = struct.unpack_from("<I", d, fh + 4)[0]
        nsec = struct.unpack_from("<H", d, fh + 2)[0]
        opt_size = struct.unpack_from("<H", d, fh + 16)[0]
        opt = fh + 20
        magic = struct.unpack_from("<H", d, opt)[0]
        if magic == 0x20B:
            self.image_base = struct.unpack_from("<Q", d, opt + 24)[0]
            ndir_off = opt + 108
        elif magic == 0x10B:
            self.image_base = struct.unpack_from("<I", d, opt + 28)[0]
            ndir_off = opt + 92
        else:
            raise Fatal("%s 未知的 OptionalHeader magic 0x%X" % (path, magic))
        self.size_of_image = struct.unpack_from("<I", d, opt + 56)[0]
        ndir = struct.unpack_from("<I", d, ndir_off)[0]
        self._dirs = [struct.unpack_from("<II", d, ndir_off + 4 + 8 * i)
                      for i in range(min(ndir, 16))]
        sec_off = opt + opt_size
        self.sections = []
        for i in range(nsec):
            b = sec_off + i * 40
            name = d[b:b + 8].rstrip(b"\0").decode("latin-1")
            vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", d, b + 8)
            self.sections.append((name, va, vsize, rawsize, rawptr))
        self.text, self.text_va = b"", 0
        for name, va, vsize, rawsize, rawptr in self.sections:
            if name == ".text":
                self.text = d[rawptr:rawptr + max(vsize, rawsize)]
                self.text_va = va
        if not self.text:
            raise Fatal("%s 没有 .text 段" % path)
        self._data_floor = 0
        self._pdata = None
        self._pdata_folded = None

    def section_of(self, rva):
        for name, va, vsize, rawsize, rawptr in self.sections:
            if va <= rva < va + max(vsize, rawsize):
                return name, va, vsize, rawsize, rawptr
        return None

    def read(self, rva, n):
        s = self.section_of(rva)
        if not s:
            return None
        _, va, vsize, rawsize, rawptr = s
        off = rawptr + (rva - va)
        if off < 0 or off + n > len(self.data):
            return None
        return self.data[off:off + n]

    def text_slice(self, rva, n):
        o = rva - self.text_va
        if o < 0 or o + n > len(self.text):
            raise Fatal("RVA 0x%X 越出 .text" % rva)
        return self.text[o:o + n]

    def in_image(self, value):
        if self.image_base <= value < self.image_base + self.size_of_image:
            return True
        for name, va, vsize, rawsize, rawptr in self.sections:
            if va <= value < va + max(vsize, rawsize):
                return True
        return False

    def data_section_floor(self):
        """数据段起始 RVA 的最小值。

        .text 在数据段之前，结构体字段偏移不可能跨过整个代码段（16MB），
        所以比它大的 disp32 只可能是全局数据的绝对地址。
        """
        if self._data_floor:
            return self._data_floor
        floor = 0
        for name, va, vsize, rawsize, rawptr in self.sections:
            if name in (".rdata", ".data"):
                floor = va if not floor else min(floor, va)
        self._data_floor = floor
        return floor

    def pdata(self):
        if self._pdata is not None:
            return self._pdata
        out = []
        if len(self._dirs) > 3:
            rva, size = self._dirs[3]
            raw = self.read(rva, size) if rva and size else None
            if raw:
                for i in range(size // 12):
                    b, e, u = struct.unpack_from("<III", raw, i * 12)
                    if e > b:
                        out.append((b, e - b, u))
        out.sort()
        self._pdata = out
        return out


    def pdata_folded(self):
        """折叠 CHAININFO：同属一个主函数的分块合并成 [主起点, 最大 end)。

        .pdata 会把一个函数切成多段（chained unwind），若直接用原始条目当边界，
        大函数会被当成若干碎片 —— 分支保留判据与跳转表判据都会误判。
        返回 [(begin, end)]，按 begin 升序。"""
        if getattr(self, "_pdata_folded", None) is not None:
            return self._pdata_folded
        ent = self.pdata()
        if not ent:
            return []
        by_begin = {b: (b, e, u) for b, e, u in ent}
        root_of = {}
        for b, e, u in ent:
            cur = b
            seen = set()
            while cur in by_begin and cur not in seen:
                seen.add(cur)
                info = self._chain_prev(by_begin[cur][2])
                if info is None or info not in by_begin or info == cur:
                    break
                cur = info
            root_of[b] = cur
        max_end = {}
        for b, e, u in ent:
            r = root_of.get(b, b)
            end = b + e
            if r not in max_end or end > max_end[r]:
                max_end[r] = end
        out = [(r, end) for r, end in max_end.items()]
        out.sort()
        self._pdata_folded = out
        return out

    def _chain_prev(self, unwind_rva):
        """若 UNWIND_INFO 带 CHAININFO，返回链向的 RUNTIME_FUNCTION.BeginAddress。"""
        hdr = self.read(unwind_rva, 4)
        if not hdr or len(hdr) < 4:
            return None
        flags = hdr[0] >> 3
        if not (flags & 0x04):
            return None
        codes = hdr[2]
        off = unwind_rva + 4 + 2 * codes + (2 if (codes & 1) else 0)
        rf = self.read(off, 8)
        if not rf or len(rf) < 8:
            return None
        begin, _end, _u = struct.unpack('<III', rf[:8] + b'\0\0\0\0') if False else struct.unpack('<II', rf[:8]) + (0,)
        return begin

    def version_note(self):
        return "TimeDateStamp 0x%08X / SizeOfImage 0x%X" % (self.timestamp, self.size_of_image)

# ============================================================================
# 反汇编与 mask
# ============================================================================
try:
    import capstone
    from capstone import x86 as cs_x86
except ImportError:
    raise SystemExit("需要 capstone：pip install capstone")


class Decoder:
    def __init__(self):
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

    def one(self, pe, rva):
        raw = pe.read(rva, 15)
        if not raw:
            return None
        for insn in self.md.disasm(raw, rva):
            return insn
        return None

    def at(self, pe, rva, count):
        raw = pe.read(rva, 15 * max(count, 1))
        if not raw:
            return []
        out, n = [], 0
        for insn in self.md.disasm(raw, rva):
            out.append(insn)
            n += 1
            if n >= count:
                break
        return out


# ---- HDE64（纯 Python 移植，逐语句对照 third_party/hde/hde64.c）----
# 表与 C 版同一份数据（529 字节，zlib+base64 内嵌），保证掩码与 buildcalc 完全一致。
_HDE_TABLE_B64 = (
    'eNpVjr1rVEEUxc/M7L79AJe3CknKlAGbgH9ARl0EQYhokWJShBBSRJBAYAMiPBFMI8KyVSohxVgkQU1UEBV2stl8IAsWIkKqLUKEFSQ2YuX1vEeE9XeZy73n3nMZv+7f+nWf5izCGZuhG9bIlvfPQvh61AvHod/v9VYPf/z0n71f6z8NoR1OTFJNVKImlNp43JhzKU3n6o1m0w2wsNRwt0haL99ffuTcorv3ol4fWFlRRuXMF0ZXfTCnxuRwk8goUaSjYxFRMFUxnf1DHUO6lEEUrSKhHVe1ocQ1inwsJCbcBR0kQg5aENq0GPPRokyBJLiUXaKnlblRyC4Mkumtf11CwZLL19N844o9Y7J2m7k2dXXaztj/mJu/e8fahWuc8rmatemdiKgo0lGECOUyFV0oRPoc5Uo+rzWQI3m2HFWAImKMYBRjGMcD9VCt4NenPxMbeIktvMK73+8RsIOD1qzgiaAj2BP+/LuSyvkiLpQwVMRwCRdLeC6FbcFrwRvBrsKBtL4VcarxF5L3rMs='
)
_HDE_TABLE = None

def _hde_table():
    global _HDE_TABLE
    if _HDE_TABLE is None:
        import base64, zlib
        _HDE_TABLE = zlib.decompress(base64.b64decode(_HDE_TABLE_B64))
    return _HDE_TABLE

# -*- coding: utf-8 -*-

C_NONE, C_MODRM, C_IMM8, C_IMM16, C_IMM_P66 = 0x00, 0x01, 0x02, 0x04, 0x10
C_REL8, C_REL32, C_GROUP, C_ERROR = 0x20, 0x40, 0x80, 0xFF
PRE_ANY, PRE_NONE, PRE_F2, PRE_F3 = 0x00, 0x01, 0x02, 0x04
PRE_66, PRE_67, PRE_LOCK, PRE_SEG, PRE_ALL = 0x08, 0x10, 0x20, 0x40, 0xFF
DELTA_OPCODES, DELTA_FPU_REG, DELTA_FPU_MODRM, DELTA_PREFIXES = 0x4A, 0xFD, 0x104, 0x13C
DELTA_OP_LOCK_OK, DELTA_OP2_LOCK_OK, DELTA_OP_ONLY_MEM, DELTA_OP2_ONLY_MEM = 0x1AE, 0x1C6, 0x1D8, 0x1E7
F_MODRM, F_SIB, F_IMM8, F_IMM16, F_IMM32, F_IMM64 = 1, 2, 4, 8, 0x10, 0x20
F_DISP8, F_DISP16, F_DISP32, F_RELATIVE = 0x40, 0x80, 0x100, 0x200
F_ERROR, F_ERROR_OPCODE, F_ERROR_LENGTH, F_ERROR_LOCK, F_ERROR_OPERAND = 0x1000, 0x2000, 0x4000, 0x8000, 0x10000
F_PREFIX_REX = 0x40000000

class _Hde(object):
    __slots__ = ('len','p_rep','p_lock','p_seg','p_66','p_67','rex','rex_w','rex_r','rex_x','rex_b',
                 'opcode','opcode2','modrm','modrm_mod','modrm_reg','modrm_rm','sib','sib_scale',
                 'sib_index','sib_base','imm','disp','flags')
    def __init__(self):
        for s in self.__slots__:
            setattr(self, s, 0)

class _Eof(Exception):
    pass

def _hde64_disasm(code, pos, limit):
    T = _hde_table()
    hs = _Hde()
    p = pos
    pref = 0
    def u8():
        nonlocal p
        if p >= limit: raise _Eof
        v = code[p]; p += 1; return v
    try:
        for _ in range(16):
            c = u8()
            if c == 0xf3: hs.p_rep = c; pref |= PRE_F3
            elif c == 0xf2: hs.p_rep = c; pref |= PRE_F2
            elif c == 0xf0: hs.p_lock = c; pref |= PRE_LOCK
            elif c in (0x26, 0x2e, 0x36, 0x3e, 0x64, 0x65): hs.p_seg = c; pref |= PRE_SEG
            elif c == 0x66: hs.p_66 = c; pref |= PRE_66
            elif c == 0x67: hs.p_67 = c; pref |= PRE_67
            else: break
        else:
            c = u8()
        hs.flags = pref << 23
        if not pref: pref |= PRE_NONE
        op64 = 0
        ht = 0
        if (c & 0xf0) == 0x40:
            hs.flags |= F_PREFIX_REX
            hs.rex = c
            hs.rex_w = (c & 0xf) >> 3
            if hs.rex_w and p < limit and (code[p] & 0xf8) == 0xb8: op64 += 1
            hs.rex_r = (c & 7) >> 2
            hs.rex_x = (c & 3) >> 1
            hs.rex_b = c & 1
            c = u8()
            if (c & 0xf0) == 0x40:
                hs.flags |= F_ERROR | F_ERROR_OPCODE
                return (0, hs)
        hs.opcode = c
        if c == 0x0f:
            hs.opcode2 = c = u8()
            ht += DELTA_OPCODES
        elif 0xa0 <= c <= 0xa3:
            op64 += 1
            if pref & PRE_67: pref |= PRE_66
            else: pref &= ~PRE_66
        opcode = c
        cflags = T[ht + T[ht + (opcode >> 2)] + (opcode & 3)]
        if cflags == C_ERROR:
            hs.flags |= F_ERROR | F_ERROR_OPCODE
            cflags = 0
            if (opcode & -3) == 0x24: cflags += 1
        x = 0
        if cflags & C_GROUP:
            b = ht + (cflags & 0x7f)
            t = T[b] | (T[b + 1] << 8)
            cflags = t & 0xFF
            x = (t >> 8) & 0xFF
        if hs.opcode2:
            hb = DELTA_PREFIXES
            if T[hb + T[hb + (opcode >> 2)] + (opcode & 3)] & pref:
                hs.flags |= F_ERROR | F_ERROR_OPCODE
        # ModRM / SIB / disp
        if cflags & C_MODRM:
            hs.flags |= F_MODRM
            c = u8()
            hs.modrm = c
            m_mod = c >> 6; m_rm = c & 7; m_reg = (c & 0x3f) >> 3
            hs.modrm_mod, hs.modrm_rm, hs.modrm_reg = m_mod, m_rm, m_reg
            if x and ((x << m_reg) & 0x80):
                hs.flags |= F_ERROR | F_ERROR_OPCODE
            if not hs.opcode2 and 0xd9 <= opcode <= 0xdf:
                t = opcode - 0xd9
                if m_mod == 3:
                    b = DELTA_FPU_MODRM + t * 8
                    t = (T[b + m_reg] << m_rm) & 0xff
                else:
                    b = DELTA_FPU_REG
                    t = (T[b + t] << m_reg) & 0xff
                if t & 0x80:
                    hs.flags |= F_ERROR | F_ERROR_OPCODE
            if pref & PRE_LOCK:
                if m_mod == 3:
                    hs.flags |= F_ERROR | F_ERROR_LOCK
                else:
                    ok = False
                    if hs.opcode2:
                        i = DELTA_OP2_LOCK_OK; end = DELTA_OP_ONLY_MEM
                        while i < end:
                            if T[i] == opcode:
                                if not ((T[i + 1] << m_reg) & 0x80): ok = True
                                break
                            i += 2
                    else:
                        op2 = opcode & 0xfe
                        i = DELTA_OP_LOCK_OK; end = DELTA_OP2_LOCK_OK
                        while i < end:
                            if T[i] == op2:
                                if not ((T[i + 1] << m_reg) & 0x80): ok = True
                                break
                            i += 2
                    if not ok:
                        hs.flags |= F_ERROR | F_ERROR_LOCK
            if hs.opcode2:
                if opcode in (0x20, 0x22):
                    m_mod = 3
                    if m_reg > 4 or m_reg == 1: hs.flags |= F_ERROR | F_ERROR_OPERAND
                elif opcode in (0x21, 0x23):
                    m_mod = 3
                    if m_reg == 4 or m_reg == 5: hs.flags |= F_ERROR | F_ERROR_OPERAND
            else:
                if opcode == 0x8c:
                    if m_reg > 5: hs.flags |= F_ERROR | F_ERROR_OPERAND
                elif opcode == 0x8e:
                    if m_reg == 1 or m_reg > 5: hs.flags |= F_ERROR | F_ERROR_OPERAND
            if m_mod == 3:
                if hs.opcode2:
                    i = DELTA_OP2_ONLY_MEM; end = len(T)
                else:
                    i = DELTA_OP_ONLY_MEM; end = DELTA_OP2_ONLY_MEM
                while i < end:
                    if T[i] == opcode:
                        if (T[i + 1] & pref) and not ((T[i + 1] << m_reg) & 0x80):
                            hs.flags |= F_ERROR | F_ERROR_OPERAND
                        break
                    i += 2
            elif hs.opcode2:
                if opcode in (0x50, 0xd7, 0xf7):
                    if pref & (PRE_NONE | PRE_66): hs.flags |= F_ERROR | F_ERROR_OPERAND
                elif opcode == 0xd6:
                    if pref & (PRE_F2 | PRE_F3): hs.flags |= F_ERROR | F_ERROR_OPERAND
                elif opcode == 0xc5:
                    hs.flags |= F_ERROR | F_ERROR_OPERAND
            c = u8()
            if m_reg <= 1:
                if opcode == 0xf6: cflags |= C_IMM8
                elif opcode == 0xf7: cflags |= C_IMM_P66
            disp_size = 0
            if m_mod == 0:
                if pref & PRE_67:
                    if m_rm == 6: disp_size = 2
                else:
                    if m_rm == 5: disp_size = 4
            elif m_mod == 1:
                disp_size = 1
            elif m_mod == 2:
                disp_size = 2
                if not (pref & PRE_67): disp_size <<= 1
            if m_mod != 3 and m_rm == 4:
                hs.flags |= F_SIB
                p += 1
                hs.sib = c
                hs.sib_scale = c >> 6
                hs.sib_index = (c & 0x3f) >> 3
                hs.sib_base = c & 7
                if hs.sib_base == 5 and not (m_mod & 1): disp_size = 4
            p -= 1
            if disp_size == 1:
                hs.flags |= F_DISP8; hs.disp = code[p]
            elif disp_size == 2:
                hs.flags |= F_DISP16; hs.disp = struct.unpack_from('<H', code, p)[0]
            elif disp_size == 4:
                hs.flags |= F_DISP32; hs.disp = struct.unpack_from('<I', code, p)[0]
            p += disp_size
        elif pref & PRE_LOCK:
            hs.flags |= F_ERROR | F_ERROR_LOCK

        # 立即数
        if cflags & C_IMM_P66:
            if cflags & C_REL32:
                if pref & PRE_66:
                    hs.flags |= F_IMM16 | F_RELATIVE
                    p += 2
                    if p > limit: return (0, hs)
                    hs.len = p - pos
                    return (hs.len, hs)
            elif op64:
                hs.flags |= F_IMM64
                p += 8
            elif not (pref & PRE_66):
                hs.flags |= F_IMM32
                p += 4
            else:
                hs.flags |= F_IMM16
                p += 2
        else:
            if cflags & C_IMM16:
                hs.flags |= F_IMM16; p += 2
            if cflags & C_IMM8:
                hs.flags |= F_IMM8; p += 1
        if cflags & C_REL32:
            hs.flags |= F_IMM32 | F_RELATIVE; p += 4
        elif cflags & C_REL8:
            hs.flags |= F_IMM8 | F_RELATIVE; p += 1
    except (_Eof, struct.error, IndexError):
        return (0, hs)
    if p > limit:
        return (0, hs)
    ln = p - pos
    if ln > 15:
        hs.flags |= F_ERROR | F_ERROR_LENGTH
        ln = 15
    hs.len = ln
    return (ln, hs)

_PE_LAYOUT_CACHE = {}

def _pe_layout(path):
    """(data, text_rva, text_size, text_raw, data_floor, image_size)，按路径缓存。"""
    hit = _PE_LAYOUT_CACHE.get(path)
    if hit is not None:
        return hit
    d = open(path, 'rb').read()
    e = struct.unpack_from('<I', d, 0x3c)[0]
    nsec = struct.unpack_from('<H', d, e + 6)[0]
    opt_size = struct.unpack_from('<H', d, e + 20)[0]
    opt = e + 24
    image_size = struct.unpack_from('<I', d, opt + 56)[0]
    # Magic 就在 OptionalHeader 起点。早期版本误写成 opt+24（那是 ImageBase 的低 2 字节），
    # 对 PE32+ 会读到 0 而落入 else 分支、把 image_base 解析成 1，
    # 于是 build_mask 里「lea 指向 __ImageBase」的判据永不成立，跳转表的 disp32 不会被通配，
    # AOB 会留下必配的绝对地址 —— 换版本整体平移后静默失效。
    magic = struct.unpack_from('<H', d, opt)[0]
    if magic == 0x20B:
        image_base = struct.unpack_from('<Q', d, opt + 24)[0]
    elif magic == 0x10B:
        image_base = struct.unpack_from('<I', d, opt + 28)[0]
    else:
        raise Fatal("%s: OptionalHeader.Magic=0x%X 不是 PE32/PE32+" % (path, magic))
    sec = opt + opt_size
    text_rva = text_size = text_raw = 0
    floor = 0
    for i in range(nsec):
        b = sec + i * 40
        name = d[b:b + 8]
        vsize, va, rawsize, rawptr = struct.unpack_from('<IIII', d, b + 8)
        chars = struct.unpack_from('<I', d, b + 36)[0]
        if name[:5] == b'.text':
            text_rva, text_size, text_raw = va, vsize, rawptr
        if (chars & 0x20000000) == 0 and vsize:
            if floor == 0 or va < floor:
                floor = va
    hit = (d, text_rva, text_size, text_raw, floor, image_size, image_base)
    _PE_LAYOUT_CACHE[path] = hit
    return hit


def _looks_like_rva_table(data, text_raw, text_rva, text_len,
                           table_rva, func_begin, func_end):
    """表的前几项是不是 RVA 且落回本函数体（switch 跳转表特征）。

    结构体偏移不会有这种性质：它后面跟的是普通数据，不是指向本函数代码的 RVA。
    """
    if not data or table_rva < text_rva:
        return False
    off = table_rva - text_rva
    if off + 8 > text_len:
        return False
    # 跳转表的表项是「case 标号的 RVA」：必然落在 .text 内、且小于表自身
    # （表一律排在被它服务的代码之后）。实测本版 72 张 jpt_ 表全部满足。
    # 不要求「落在本函数体内」——叶子函数没有 .pdata 边界，那条判据会漏。
    # 边界可信时额外要求表项落在函数体内（case 标号就在本函数里）；
    # 叶子函数没有 .pdata 边界，退回只比大小。
    bounds_known = func_end > func_begin
    checked = 0
    for i in range(4):
        if off + (i + 1) * 4 > text_len:
            break
        v = struct.unpack_from('<I', data, text_raw + off + i * 4)[0]
        if not (text_rva <= v < text_rva + text_len):
            return False
        if v >= table_rva:
            return False
        if bounds_known and not (func_begin <= v < func_end):
            return False
        checked += 1
    return checked >= 2


def _looks_like_byte_dispatch_table(code, n, off, hs, base_reg, code_rva,
                                    text_base, text_raw, text_rva, text_len,
                                    func_begin, func_end):
    """两级 switch 的 byte 表：movzx byte [imageBase+index+disp1]
    后面紧跟 mov dword [imageBase+index*4+disp2]，且 disp2 是 RVA 表。"""
    if not (hs.flags & F_MODRM) or hs.modrm_mod == 3:
        return False
    if not (hs.flags & F_SIB) or not (hs.flags & F_DISP32):
        return False
    if hs.modrm_rm != 4:
        return False
    op = off
    while op < off + 15 and 0x40 <= code[op] <= 0x4F:
        op += 1
    if op + 1 >= off + 15 or code[op] != 0x0F or code[op + 1] not in (0xB6, 0xBE):
        return False
    index = (hs.sib_index & 7) | (hs.rex_x << 3)
    cur_base = (hs.sib_base & 7) | (hs.rex_b << 3)
    if index == 4 and hs.rex_x == 0:
        return False
    if cur_base != base_reg:
        return False
    dst = (hs.modrm_reg & 7) | (hs.rex_r << 3)
    # AOB 只存前 64 字节；第二条表访问可能在窗口外，用完整 .text 扫描。
    if (text_base is not None and code_rva >= text_rva and
            text_raw + text_len <= len(text_base)):
        scan = text_base
        scan_len = text_raw + text_len
        q = text_raw + (code_rva - text_rva) + off + hs.len
    else:
        scan = code
        scan_len = n
        q = off + hs.len
    for _ in range(6):
        if q >= scan_len:
            break
        l2, h2 = _hde64_disasm(scan, q, scan_len)
        if l2 == 0 or (h2.flags & F_ERROR) or l2 > 15 or q + l2 > scan_len:
            break
        if ((h2.flags & F_MODRM) and h2.modrm_mod != 3 and
                (h2.flags & F_SIB) and (h2.flags & F_DISP32)):
            b2 = (h2.sib_base & 7) | (h2.rex_b << 3)
            i2 = (h2.sib_index & 7) | (h2.rex_x << 3)
            if b2 == base_reg and i2 == dst and h2.sib_scale == 2:
                imm2 = 0
                if h2.flags & F_IMM8:
                    imm2 = 1
                elif h2.flags & F_IMM16:
                    imm2 = 2
                elif h2.flags & F_IMM32:
                    imm2 = 4
                elif h2.flags & F_IMM64:
                    imm2 = 8
                if imm2 + 4 <= l2:
                    d2 = struct.unpack_from('<I', scan, q + l2 - imm2 - 4)[0]
                    if _looks_like_rva_table(text_base, text_raw, text_rva, text_len,
                                             d2, func_begin, func_end):
                        return True
        q += l2
    return False


def build_mask(code, n, code_rva, func_begin, func_end, data_floor, image_size,
               text_base=None, text_raw=0, text_rva=0, text_len=0, image_base=0):
    """逐字节 mask（0xFF 必配 / 0x00 通配），规则与 buildcalc 的 BuildMask 一致。"""
    out = bytearray([0xFF] * n)
    base_at = [0] * 16
    off = 0
    while off < n:
        ln, hs = _hde64_disasm(code, off, n)
        if ln == 0 or (hs.flags & F_ERROR) or ln > 15 or off + ln > n:
            break
        imm_b = 0
        disp_b = 0
        if hs.flags & F_IMM8:
            imm_b = 1
        elif hs.flags & F_IMM16:
            imm_b = 2
        elif hs.flags & F_IMM32:
            imm_b = 4
        elif hs.flags & F_IMM64:
            imm_b = 8
        if hs.flags & F_DISP8:
            disp_b = 1
        elif hs.flags & F_DISP16:
            disp_b = 2
        elif hs.flags & F_DISP32:
            disp_b = 4
        imm_off = (ln - imm_b) if imm_b else 0
        disp_off = (ln - imm_b - disp_b) if (imm_b + disp_b) <= ln else 0
        if hs.flags & F_RELATIVE:
            keep = False
            if func_end > func_begin:
                rel = 0
                if imm_b == 1:
                    rel = struct.unpack_from('<b', code, off + imm_off)[0]
                elif imm_b == 2:
                    rel = struct.unpack_from('<h', code, off + imm_off)[0]
                elif imm_b == 4:
                    rel = struct.unpack_from('<i', code, off + imm_off)[0]
                tgt = code_rva + off + ln + rel
                keep = func_begin <= tgt < func_end
            if (not keep) and 0 < imm_b <= 4:
                for k in range(imm_b):
                    out[off + imm_off + k] = 0
        # lea rXX, [rip+disp] 且目标等于映像基址 -> 记 rXX 为基址寄存器
        if ((hs.flags & F_MODRM) and hs.opcode == 0x8D and hs.modrm_mod == 0 and
                hs.modrm_rm == 5 and (hs.flags & F_SIB) == 0 and
                (hs.flags & F_DISP32) and image_base):
            d = struct.unpack_from('<i', code, off + disp_off)[0]
            tgt = image_base + code_rva + off + ln + d
            dst = (hs.modrm_reg & 7) | (hs.rex_r << 3)
            # 编译器取 __ImageBase 时，RIP 相对目标实际落在 PE 头区（image_base + 小偏移），
            # 不是精确的 image_base（实测分派代码写成 image_base+0x40）。
            # 之前用严格相等，跳转表的 disp32 就被当成必配字节保留，
            # 换版本整体平移后 AOB 验不过，正确候选被否决。
            base_at[dst] = (off + ln) if (image_base <= tgt < image_base + 0x1000) else 0
        has_modrm = (hs.flags & F_MODRM) != 0
        is_mem = has_modrm and hs.modrm_mod != 3
        if is_mem and (hs.flags & F_DISP32) and disp_b == 4 and data_floor != 0:
            rip_rel = (hs.modrm_mod == 0) and (hs.modrm_rm == 5) and (hs.flags & F_SIB) == 0
            if rip_rel:
                for k in range(4):
                    out[off + disp_off + k] = 0
            else:
                disp = struct.unpack_from('<i', code, off + disp_off)[0]
                if not (disp < 0 or (disp & 0xffffffff) >= 0x80000000):
                    u = disp & 0xffffffff
                    if hs.modrm_rm == 4 and (hs.flags & F_SIB):
                        base_reg = (hs.sib_base & 7) | (hs.rex_b << 3)
                    else:
                        base_reg = (hs.modrm_rm & 7) | (hs.rex_b << 3)
                    base_ok = (base_at[base_reg] != 0 and
                               off >= base_at[base_reg] and
                               off - base_at[base_reg] <= 64)
                    tbl = (base_ok and text_base is not None and
                           _looks_like_rva_table(text_base, text_raw, text_rva, text_len, u,
                                                 func_begin, func_end))
                    byte_tbl = (base_ok and text_base is not None and
                                _looks_like_byte_dispatch_table(
                                    code, n, off, hs, base_reg, code_rva, text_base,
                                    text_raw, text_rva, text_len, func_begin, func_end))
                    if u >= data_floor or tbl or byte_tbl:
                        # 后半：基址寄存器已确认是映像基址，且该 RVA 处的表项都是
                        # 「落在 .text、小于表地址」的代码地址 -> 跳转表，通配。
                        for k in range(4):
                            out[off + disp_off + k] = 0
        if (hs.flags & F_IMM64) and not (hs.flags & F_RELATIVE) and image_size and imm_b == 8:
            v = struct.unpack_from('<Q', code, off + imm_off)[0]
            if v < image_size:
                for k in range(8):
                    out[off + imm_off + k] = 0
        off += ln
    return bytes(out)


def mask_via_helper(pe_path, rva, ln, func_end=0):
    """纯 Python 生成 (body, mask)：HDE64 解码 + 与 buildcalc 相同的掩码规则。

    返回长度 = min(ln, 64)。不再依赖 buildcalc.exe / capstone。
    """
    if not pe_path:
        return None
    try:
        data, text_rva, text_size, text_raw, floor, image_size, image_base = _pe_layout(pe_path)
    except Exception:
        return None
    if rva < text_rva:
        return None
    start = text_raw + (rva - text_rva)
    if start < 0 or start + ln > len(data):
        return None
    body = data[start:start + ln]
    mask = build_mask(body, len(body), rva, rva, func_end, floor, image_size,
                       data, text_raw, text_rva, text_size, image_base)
    return bytearray(body), bytearray(mask)

def instruction_mask(insn, pe=None, func=None):
    """逐字节 mask：0xFF 必配 / 0x00 通配。判据见模块 docstring。"""
    mask = [0xFF] * insn.size

    def wipe(off, size):
        if off <= 0 or size <= 0:
            return
        for k in range(size):
            p = off + k
            if 0 <= p < len(mask):
                mask[p] = 0x00

    enc = insn.encoding
    if insn.group(capstone.CS_GRP_BRANCH_RELATIVE):
        # 函数内跳转的目标随函数一起搬家，相对偏移是稳定的，保留它换判别力；
        # 只有跳出函数体的分支（尾部 call、共享尾声的 jcc）才通配。
        # func 必须与 insn.address 同地址空间：(begin, end)。
        keep = False
        if func is not None and insn.operands and insn.operands[0].type == cs_x86.X86_OP_IMM:
            if func[0] <= insn.operands[0].imm < func[1]:
                keep = True
        if not keep:
            wipe(enc.imm_offset, enc.imm_size)

    data_floor = pe.data_section_floor() if pe is not None else 0
    try:
        for op in insn.operands:
            if op.type != cs_x86.X86_OP_MEM or not enc.disp_size:
                continue
            if op.mem.base == cs_x86.X86_REG_RIP:
                wipe(enc.disp_offset, 4)
                break
            if enc.disp_size == 4 and data_floor:
                value = op.mem.disp
                if value < 0 or value >= 0x80000000:
                    break
                if value >= data_floor:
                    wipe(enc.disp_offset, 4)
                    break
    except capstone.CsError:
        pass

    if enc.imm_size == 8 and not insn.group(capstone.CS_GRP_BRANCH_RELATIVE):
        if pe is not None:
            raw = insn.bytes[enc.imm_offset:enc.imm_offset + 8]
            if len(raw) == 8 and pe.in_image(int.from_bytes(raw, "little")):
                wipe(enc.imm_offset, 8)
    return mask


def insn_bytes(pe, insn):
    return pe.text_slice(insn.address, insn.size)


# ============================================================================
# 扫描
# ============================================================================
_NP_CACHE = {}


def _np_text(text):
    key = id(text)
    hit = _NP_CACHE.get(key)
    if hit is None or hit[0] is not text:
        hit = (text, np.frombuffer(text, dtype=np.uint8))
        _NP_CACHE[key] = hit
    return hit[1]


def _longest_fixed_run(mask, lo=0, hi=None):
    hi = len(mask) if hi is None else hi
    best_len, best_off, i = 0, lo, lo
    while i < hi:
        if mask[i]:
            j = i
            while j < hi and mask[j]:
                j += 1
            if j - i > best_len:
                best_len, best_off = j - i, i
            i = j
        else:
            i += 1
    return best_len, best_off


def find_all(text, body, mask, base_rva, cap=4096):
    """在 text 里找所有满足 mask 的位置，返回 RVA 升序列表。

    两段式：最长必配段做 bytes.find 粗筛（C 速度），再 numpy 一次性核验候选。
    Python 逐字节循环核验在 16MB 映像上会退化到秒级。
    """
    n = len(mask)
    if n == 0 or n > len(text):
        return []
    best_len, best_off = _longest_fixed_run(mask)
    if best_len < 3:
        arr = _np_text(text)
        m = np.asarray(mask, dtype=np.uint8)
        b = np.frombuffer(body, dtype=np.uint8)
        limit = len(text) - n + 1
        if limit <= 0:
            return []
        out = []
        step = max(1, (1 << 22) // max(n, 1))
        for start in range(0, limit, step):
            end = min(limit, start + step)
            win = np.lib.stride_tricks.sliding_window_view(arr[start:end + n - 1], n)
            ok = ((win & m) == (b & m)).all(axis=1)
            for p in np.nonzero(ok)[0]:
                out.append(base_rva + start + int(p))
                if len(out) >= cap:
                    return out
        return out

    seed = body[best_off:best_off + best_len]
    positions, s = [], 0
    while True:
        k = text.find(seed, s)
        if k < 0:
            break
        p = k - best_off
        if p >= 0 and p + n <= len(text):
            positions.append(p)
            if len(positions) >= 200000:
                break
        s = k + 1
    if not positions:
        return []

    arr = _np_text(text)
    m = np.asarray(mask, dtype=np.uint8)
    b = np.frombuffer(body, dtype=np.uint8)
    idx = np.array(positions, dtype=np.int64)[:, None] + np.arange(n, dtype=np.int64)[None, :]
    ok = ((arr[idx] & m) == (b & m)).all(axis=1)
    return [base_rva + positions[i] for i in np.nonzero(ok)[0][:cap]]


def to_pattern(body, mask):
    return " ".join(("%02X" % b) if m == 0xFF else "??" for b, m in zip(body, mask))


def parse_pattern(pat):
    """AOB 文本 -> (body, mask)。支持 ?? / 4? / ?4，忽略段分隔符 |。"""
    body, mask = [], []
    for tok in pat.split():
        if tok == "|":
            continue
        if tok.lower() == "xx":
            body.append(0)
            mask.append(0)
            continue
        if len(tok) != 2:
            raise ValueError("非法 token %r（必须两位一组）" % tok)
        b = m = 0
        for ch in tok:
            b <<= 4
            m <<= 4
            if ch == "?":
                continue
            b |= int(ch, 16)
            m |= 0xF
        body.append(b)
        mask.append(m)
    return bytes(body), mask

# ============================================================================
# 定位锚点
# ============================================================================
def find_instruction_start(dec, pe, rva, back=64):
    """找覆盖 rva 的那条指令的起始 RVA -> (anchor_rva, insn)。

    指令流不自同步，所以从 rva 往回一段一次性反汇编，找一条能覆盖 rva 的。
    逐字节重试是 O(back x 4KB) 的反汇编，几十个站点就能跑到天荒地老。
    """
    lo = max(rva - back, pe.text_va)
    raw = pe.read(lo, min(0x200, pe.text_va + len(pe.text) - lo))
    if raw:
        last_before = None
        for insn in dec.md.disasm(raw, lo):
            if insn.address + insn.size <= rva:
                last_before = insn
                continue
            if insn.address <= rva < insn.address + insn.size:
                return insn.address, insn
            break
        if last_before is not None and last_before.address + last_before.size == rva:
            return last_before.address, last_before
    # 退路：pdata 里 <= rva 的最后一个函数起点
    starts = [b for b, _s, _u in pe.pdata()]
    i = bisect.bisect_right(starts, rva) - 1
    if i >= 0 and rva - starts[i] < 0x4000:
        raw = pe.read(starts[i], min(0x4000, pe.text_va + len(pe.text) - starts[i]))
        if raw:
            for insn in dec.md.disasm(raw, starts[i]):
                if insn.address > rva:
                    break
                if insn.address <= rva < insn.address + insn.size:
                    return insn.address, insn
    return None, None


def find_unique_incremental(text, windows, base_rva, cap=200000):
    """一次扫描判定"最短唯一窗口" -> (index, positions)。

    所有窗口同起点，所以短窗口的命中集是长窗口的超集：从最短窗口取种子逐级过滤，
    任何一级都不会漏掉真实命中。反过来（用最长窗口的种子）会把"短窗口其实命中
    上千次"藏起来，把一条 7 字节的 AOB 错报成唯一。
    """
    if not windows:
        return -1, []
    body0, mask0 = windows[0]
    best_len, best_off = _longest_fixed_run(mask0)
    if best_len < 3:
        for wi, (b, m) in enumerate(windows):
            hits = find_all(text, b, m, base_rva)
            if len(hits) == 1:
                return wi, hits
        return -1, []

    seed = body0[best_off:best_off + best_len]
    n_full = len(mask0)
    positions, s = [], 0
    while True:
        k = text.find(seed, s)
        if k < 0:
            break
        cand = k - best_off
        if cand >= 0 and cand + n_full <= len(text):
            positions.append(cand)
            if len(positions) >= cap:
                break
        s = k + 1
    if not positions:
        return -1, []

    arr = _np_text(text)
    cand = np.array(positions, dtype=np.int64)
    for wi, (bw, mw) in enumerate(windows):
        n = len(mw)
        cand = cand[(cand + n) <= len(text)]
        if cand.size == 0:
            return -1, []
        m = np.asarray(mw, dtype=np.uint8)
        b = np.frombuffer(bw, dtype=np.uint8)
        idx = cand[:, None] + np.arange(n, dtype=np.int64)[None, :]
        ok = ((arr[idx] & m) == (b & m)).all(axis=1)
        cand = cand[ok]
        if cand.size == 0:
            return -1, []
        if cand.size == 1:
            return wi, [base_rva + int(cand[0])]
    return -1, [base_rva + int(c) for c in cand[:cap]]


# ============================================================================
# site：站点 AOB
# ============================================================================
def _function_range(pe, rva):
    """rva 所在函数的 (begin, end)；不在任何 .pdata 函数内时返回 None。

    用于 instruction_mask 的 func 参数：只有函数体内的分支偏移才保留。
    """
    end = _function_end(pe, rva)
    if end is None:
        # 叶子函数：.pdata 里没有边界，退回推断（否则所有相对分支都会被通配）。
        # 起点就是 rva 本身，不能取「前一个 .pdata 起点」——那是隔壁函数。
        end = _infer_leaf_end(pe, rva)
        return (rva, end) if end and end > rva else None
    starts = pe.pdata_folded()
    lo, hi = 0, len(starts)
    while lo < hi:
        mid = (lo + hi) // 2
        if starts[mid][0] <= rva:
            lo = mid + 1
        else:
            hi = mid
    b = starts[lo - 1][0]
    return (b, end)



def _infer_leaf_end(pe, rva):
    """叶子函数（.pdata 里没有）的结束地址推断。

    顺序解码，遇到终止指令（ret / jmp / ud2 / int3）后，若紧跟填充字节、
    或紧跟一个指向 .text 的 RVA（switch 跳转表）、或正好碰到下一个函数起点，
    就认为函数到此为止。上限取下一个 .pdata 函数起点，或 +0x800。
    """
    text, base = pe.text, pe.text_va
    n = len(text)
    off = rva - base
    if off < 0 or off >= n:
        return None
    limit = rva + 0x800
    for b, _e in pe.pdata_folded():
        if b > rva:
            limit = min(limit, b)
            break
    end = rva
    guard = 0
    while end < limit and guard < 400:
        guard += 1
        try:
            ln, hs = _hde64_disasm(text, off, n)
        except Exception:
            break
        if ln == 0 or (hs.flags & F_ERROR) or off + ln > n:
            break
        op = text[off]
        terminated = op in (0xC3, 0xC2, 0xE9, 0xEB, 0xCC)
        if op == 0xFF:
            terminated = ((text[off + 1] >> 3) & 7) == 4          # jmp r/m64
        elif op == 0x0F and off + 1 < n and text[off + 1] == 0x0B:
            terminated = True                                     # ud2
        off += ln
        end = base + off
        if not terminated:
            continue
        if end >= limit:
            break
        nb = text[off:off + 4]
        if len(nb) < 2 or nb[0] in (0xCC, 0x90):
            break
        if len(nb) >= 4:
            v = struct.unpack_from('<I', nb, 0)[0]
            if base <= v < base + n:                              # 后面是跳转表
                break
    return end


def _function_end(pe, rva):
    """rva 所在函数（CHAININFO 折叠后）的结束地址；不在任何函数内时返回 None。

    必须用折叠后的范围：.pdata 会把大函数切成多段，用碎片边界会让
    「分支目标在函数内」「跳转表项在函数内」这两条判据误判。
    """
    starts = pe.pdata_folded()
    lo, hi = 0, len(starts)
    while lo < hi:
        mid = (lo + hi) // 2
        if starts[mid][0] <= rva:
            lo = mid + 1
        else:
            hi = mid
    if lo == 0:
        return None
    b, end = starts[lo - 1]
    if b <= rva < end:
        return end
    return None


def build_site_pattern(dec, pe, site_rva, max_len=SITE_AOB_COMFORT):
    """-> (pattern, delta, anchor, index, note)；pattern 为 None 表示失败。

    AOB 锚在覆盖站点的【指令起点】，所以 目标 = 命中 + delta。
    index 是站点在多命中表里的升序位置（1 起）；1 表示唯一命中。
    """
    anchor, insn = find_instruction_start(dec, pe, site_rva)
    if insn is None:
        return None, 0, 0, 1, "无法确定覆盖 0x%X 的指令起点" % site_rva

    delta = site_rva - anchor

    # 窗口上界：只在【已知的函数体内】向后扩。
    #
    # 不设这个界的话，站点靠近函数末尾时窗口会一路滑过 CC 填充、滑进邻居函数的
    # 序言，于是"唯一"其实是靠编译器的填充长度和函数排布撑起来的 —— 换个版本
    # 填充一变整条就失效。宁可短一点配 index，也不要这种假唯一。
    #
    # 站点不在 .pdata 里的情况（thunk、跳板）没有函数体可言，只能靠反汇编自然
    # 结束：遇到 int3/nop 填充（连续 2 个字节的 CC/90）就停。
    limit = max_len
    body_end = _function_end(pe, anchor)
    if body_end is not None:
        limit = min(limit, body_end - anchor)
    raw = pe.read(anchor, limit + 16)
    if not raw:
        return None, 0, 0, 1, "0x%X 处读不到字节" % anchor
    window, total = [], 0
    for it in dec.md.disasm(raw, anchor):
        if total >= limit:
            break
        # 撞上填充就收尾（.pdata 查不到函数边界时的兜底）
        if body_end is None and it.mnemonic in ("int3", "nop") and total > 0:
            break
        window.append(it)
        total += it.size
    if not window:
        return None, 0, 0, 1, "0x%X 处反汇编失败" % anchor

    body_all, mask_all = bytearray(), []
    # 多要 16 字节：本函数的循环允许越过 limit 一整个指令，截断到 limit 会切断指令。
    # 掩码走 HDE64 实现（buildcalc，与容器同源）。capstone 在带 66 操作数前缀的
    # 指令上会把 disp32 误报成 disp_size=2，导致绝对地址漏通配；HDE64 按 ModRM 的
    # mod 位判断，不受影响。实测 1500 个随机函数两套掩码完全一致，差异只出现在
    # 这一类指令上（那一类 HDE 是对的）。helper 缺失时回退 capstone。
    _fend = body_end if body_end is not None else 0
    _fast = mask_via_helper(getattr(pe, 'path', None), anchor, limit + 16, _fend)
    if _fast is not None and len(_fast[0]) >= limit:
        body_all, mask_all = _fast[0], list(_fast[1])
    else:
        for it in window:
            body_all += insn_bytes(pe, it)
            mask_all += instruction_mask(it, pe, _function_range(pe, anchor))

    windows, cuts, acc = [], [], 0
    for it in window:
        acc += it.size
        if acc > limit:
            break
        windows.append((bytes(body_all[:acc]), mask_all[:acc]))
        cuts.append(acc)

    idx, hits = find_unique_incremental(pe.text, windows, pe.text_va)
    if idx >= 0:
        b, m = windows[idx]
        return to_pattern(b, m), delta, anchor, 1, "唯一（%d 字节）" % cuts[idx]
    b, m = windows[-1]
    # hits 里是 AOB 的命中地址，也就是【锚点】；站点地址是 anchor + delta。
    # 早先拿 site_rva 去比，delta != 0 时永远比不上，导致这类站点被误报成
    # "站点不在命中表里"（实际它就在，只是被 delta 偏开了）。
    if anchor in hits:
        pos = hits.index(anchor) + 1
        return (to_pattern(b, m), delta, anchor, pos,
                "扩到 %d 字节仍 %d 处命中，站点为升序第 %d 个" % (cuts[-1], len(hits), pos))
    return None, 0, 0, 1, "扩到 %d 字节仍 %d 处命中，且锚点不在命中表里" % (cuts[-1], len(hits))

# ============================================================================
# data：数据槽 AOB
# ============================================================================
def find_ref_instructions(dec, pe, target, prefer_lea=True):
    """扫 .text，找 RIP 相对且解析结果 == target 的指令。

    RIP 相对指令的 disp32 在指令末尾，所以 disp = target - (disp_addr + 4) 可直接
    反解，用 numpy 一次比完整段，再对极少数命中位置反汇编确认。
    """
    text, va = pe.text, pe.text_va
    if len(text) < 8:
        return []
    arr = _np_text(text)
    win = np.lib.stride_tricks.sliding_window_view(arr, 4)[:-1]
    raw_i = (win[:, 0].astype(np.int64)
             | (win[:, 1].astype(np.int64) << 8)
             | (win[:, 2].astype(np.int64) << 16)
             | (win[:, 3].astype(np.int64) << 24))
    raw_i = np.where(raw_i >= 0x80000000, raw_i - 0x100000000, raw_i)
    p_idx = np.arange(len(raw_i), dtype=np.int64)
    cand = np.nonzero(raw_i == target - (va + p_idx + 4))[0]

    hits = []
    for p_ in cand:
        p_ = int(p_)
        start = max(0, p_ - 14)
        for insn in dec.md.disasm(text[start:p_ + 8], va + start):
            e = insn.encoding
            if not e.disp_size or insn.address + e.disp_offset != va + p_:
                continue
            try:
                if any(op.type == cs_x86.X86_OP_MEM and op.mem.base == cs_x86.X86_REG_RIP
                       for op in insn.operands):
                    hits.append(insn)
            except capstone.CsError:
                pass
            break
    if prefer_lea:
        hits.sort(key=lambda i: (0 if i.mnemonic == "lea" else 1, i.address))
    return hits


def build_data_aob(dec, pe, insn, prepend=4, max_len=64):
    """目标段 = 这条 RIP 相对指令（必须以它结尾）；唯一性不足时在前面补完整指令。"""
    seg = insn_bytes(pe, insn)
    tmask = instruction_mask(insn, pe, _function_range(pe, insn.address))
    d_off = insn.encoding.disp_offset
    if (insn.encoding.disp_size or 4) != 4:
        return None, "目标指令的 disp 不是 4 字节，ResolveDataByAob 不支持"
    toks = to_pattern(seg, tmask).split()
    for k in range(d_off, d_off + 4):
        toks[k] = "xx"
    target_str = " ".join(toks)

    # 前置指令来自 pdata 函数起点：从函数开头一路解到目标，中间那些才是真前置。
    # "从目标往回 k 字节试对齐"不可靠 —— 函数的第 2 条指令没有能满足条件的起点。
    candidates = [[]]
    if prepend:
        starts = [b for b, _s, _u in pe.pdata()]
        i = bisect.bisect_right(starts, insn.address) - 1
        seq = None
        if i >= 0 and insn.address - starts[i] < 0x8000:
            whole = dec.at(pe, starts[i], 4096)
            cut = None
            for n, it in enumerate(whole):
                if it.address == insn.address:
                    cut = n
                    break
                if it.address > insn.address or it.address + it.size > insn.address:
                    cut = None
                    break
            seq = whole[:cut] if cut else None
        if seq:
            for depth in range(1, prepend + 1):
                if len(seq) >= depth:
                    candidates.append(seq[len(seq) - depth:])

    def make(pfx):
        fenv = _function_range(pe, insn.address)
        segs = [to_pattern(insn_bytes(pe, p), instruction_mask(p, pe, fenv)) for p in pfx]
        segs.append(target_str)
        return " | ".join(segs)

    best = None
    for depth in range(0, prepend + 1):
        for pfx in candidates:
            if len(pfx) < depth:
                continue
            pat = make(pfx[len(pfx) - depth:] if depth else [])
            body, mask = parse_pattern(pat)
            if len(body) > min(max_len, RUNTIME_MAX_TOKENS):
                continue
            hits = find_all(pe.text, body, mask, pe.text_va)
            if len(hits) == 1:
                return pat, "唯一（%d 字节）" % len(body)
            if best is None or len(hits) < best[0]:
                best = (len(hits), pat, len(body))
    if best is None:
        return make([]), "组合长度超限（%d 字节）" % max_len
    return best[1], "仍不唯一（%d 处命中，%d 字节）" % (best[0], best[2])


def resolve_data_aob(pe, pat, index=1):
    """复刻运行时的 ResolveDataByAob：-> (命中 RVA, 解出的全局地址, 说明)"""
    seg, byte_off = 0, 0
    pos, xx = [], []
    for t in pat.split():
        if t == "|":
            seg += 1
            continue
        pos.append((seg, byte_off, t))
        if t.lower() == "xx":
            xx.append((seg, byte_off))
        byte_off += 1
    if len(xx) != 4:
        return None, None, "xx 必须恰好 4 个（实际 %d）" % len(xx)
    segs = {s for s, _ in xx}
    if len(segs) != 1:
        return None, None, "4 个 xx 必须落在同一段"
    xseg = segs.pop()
    D = xx[0][1]
    ends = [o + 1 for s, o, _ in pos if s == xseg]
    if not ends:
        return None, None, "目标段为空"
    E = max(ends)
    if D + 4 > E:
        return None, None, "xx 越出目标段"
    body, mask = parse_pattern(pat)
    hits = find_all(pe.text, body, mask, pe.text_va)
    if len(hits) < index:
        return None, None, "命中 %d 处，取不到第 %d 个" % (len(hits), index)
    hit = hits[index - 1]
    disp = struct.unpack_from("<i", pe.text_slice(hit + D, 4))[0]
    note = "命中 %d 处，取第 %d 个" % (len(hits), index) if len(hits) > 1 else ""
    return hit, hit + E + disp, note

# ============================================================================
# C++ 表输出
# ============================================================================
# 字段用一组"名字 -> (C++ 类型, 格式化)"描述，--fields 决定顺序与取舍。
# 这样同一套输出既能给"按 RVA 查表"的结构体用，也能给"只按名字查"的用。
CPP_FIELDS = {
    "rva":   ("uintptr_t", lambda v: "0x%X" % v),
    "aob":   ("const char*", lambda v: '"%s"' % v),
    "delta": ("int", lambda v: "%d" % v),
    "index": ("uint32_t", lambda v: "%d" % v),
    "name":  ("const char*", lambda v: '"%s"' % v),
}


def emit_cpp(rows, struct, array, fields, note="", out_path=None):
    """rows: [dict]。fields: 逗号/空格分隔的字段名（见 CPP_FIELDS）。

    只输出 rows 里都存在的字段，缺的自动跳过 —— 调用方不必为 site/data 各写一份。
    """
    want = [f.strip() for f in fields.replace(",", " ").split() if f.strip()]
    unknown = [f for f in want if f not in CPP_FIELDS]
    if unknown:
        raise Fatal("--fields 里有不认识的字段：%s（可选：%s）"
                    % (", ".join(unknown), " ".join(CPP_FIELDS)))
    if not rows:
        raise Fatal("没有可输出的条目")
    use = [f for f in want if all(f in r for r in rows)]
    dropped = [f for f in want if f not in use]
    if not use:
        raise Fatal("--fields 指定的字段在这些条目里一个都不存在")
    width = max(len(f) for f in use)
    help_text = {
        "rva": "查表 key，与调用侧的那个数一致",
        "aob": "特征码；已按指令语义通配（rel32 / RIP-disp / 绝对 disp32）",
        "delta": "patchAddr = hit + delta（锚点在指令起点，站点可能落在指令中间）",
        "index": "AOB 多命中时取升序第几个（1 起）",
        "name": "名字，仅给人看",
    }

    out = ["#pragma once", "#include <cstdint>", ""]
    if note and note.strip():
        out += ["// " + ln if ln.strip() else "//" for ln in note.strip().splitlines()]
        out.append("//")
    out.append("// 由 tools/aobgen.py --emit-cpp 生成，改调用点后重跑，不要手改。")
    out.append("//")
    for f in use:
        out.append("// %-*s: %s" % (width, f, help_text.get(f, "")))
    out.append("")
    out.append("struct %s {" % struct)
    for f in use:
        out.append("    %-12s %s;" % (CPP_FIELDS[f][0], f))
    out.append("};")
    out.append("")
    out.append("constexpr %s %s[] = {" % (struct, array))
    for r in rows:
        out.append("    { %s }," % ", ".join(CPP_FIELDS[f][1](r[f]) for f in use))
    out.append("};")
    out.append("")
    out.append("constexpr size_t %sCount = sizeof(%s) / sizeof(%s[0]);"
               % (array, array, array))
    if dropped:
        out.append("")
        out.append("// 注意：--fields 里的 %s 在这些条目里不存在，已跳过。"
                   % ", ".join(dropped))
    text = "\n".join(out) + "\n"

    if out_path:
        with open(out_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print("\n写入 %s（%d 条，字段 %s）" % (out_path, len(rows), ", ".join(use)))
    else:
        print()
        print(text)
    return text
    if out_path:
        with open(out_path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        print("写入 %s" % out_path)
    else:
        print()
        print(text)


# ============================================================================
# 输入：从文件读 AOB
# ============================================================================
def parse_check_items(lines):
    """把若干行文本解析成待核对的条目。

    每行格式（名字与 index 都可省）：
        AOB
        名字=AOB
        AOB@index
        名字=AOB@index
    `#` 起注释，空行忽略。名字里允许出现除 `=` 和 `@` 之外的任意字符。
    """
    items = []
    for n, raw in enumerate(lines, 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        name = None
        index = None
        if "=" in line:
            name, line = line.split("=", 1)
            name = name.strip()
            line = line.strip()
        if "@" in line:
            line, idx = line.rsplit("@", 1)
            line = line.strip()
            idx = idx.strip()
            if not idx.isdigit():
                raise Fatal("第 %d 条的 index 不是数字：%r" % (n, idx))
            index = int(idx)
        if not line:
            raise Fatal("第 %d 条没有 AOB" % n)
        items.append((name or ("#%d" % n), line, index))
    if not items:
        raise Fatal("没有可核对的 AOB")
    return items


# ============================================================================
# 路径发现
# ============================================================================
def _steam_roots():
    roots = []
    env = os.environ.get("CIV6_STEAM_DIR")
    if env:
        roots.append(env)
    if os.name == "nt":
        try:
            import winreg
            for hive, key in ((winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam"),
                              (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam")):
                try:
                    with winreg.OpenKey(hive, key) as k:
                        for name in ("SteamPath", "InstallPath"):
                            try:
                                roots.append(winreg.QueryValueEx(k, name)[0])
                            except OSError:
                                pass
                except OSError:
                    pass
        except ImportError:
            pass
    for base in ("C:", "D:", "E:", "F:"):
        roots.append(os.path.join(base + os.sep, "SteamLibrary"))
        roots.append(os.path.join(base + os.sep, "Steam"))
        roots.append(os.path.join(base + os.sep, "Program Files (x86)", "Steam"))
    return [r for r in roots if r]


def find_game_dir(explicit=None):
    if explicit:
        return explicit if os.path.isdir(explicit) else None
    env = os.environ.get("CIV6_GAME_DIR")
    if env and os.path.isdir(env):
        return env
    name = "Sid Meier's Civilization VI"
    cands = []
    for root in _steam_roots():
        cands.append(os.path.join(root, "steamapps", "common", name))
        vdf = os.path.join(root, "steamapps", "libraryfolders.vdf")
        if os.path.isfile(vdf):
            try:
                with open(vdf, "r", encoding="utf-8", errors="replace") as f:
                    for m in re.finditer(r'"path"\s*"([^"]+)"', f.read()):
                        cands.append(os.path.join(m.group(1).replace("\\\\", "\\"),
                                                  "steamapps", "common", name))
            except OSError:
                pass
    for c in cands:
        if os.path.isdir(c):
            return c
    return None


def resolve_exe(arg, game_dir):
    if arg:
        if not os.path.isfile(arg):
            raise Fatal("找不到 %s" % arg)
        return PEImage(arg)
    gd = find_game_dir(game_dir)
    if not gd:
        raise Fatal("找不到游戏目录：请用 --exe 指定 PE，或用 --game-dir / CIV6_GAME_DIR")
    base = os.path.join(gd, "Base", "Binaries", "Win64Steam")
    p = os.path.join(base, "CivilizationVI.exe")
    if not os.path.isfile(p):
        raise Fatal("游戏目录下没有 %s（DX12 版请直接用 --exe 指定路径）"
                    % os.path.basename(p))
    return PEImage(p)

# ============================================================================
# 子命令
# ============================================================================
def cmd_site(args):
    pe = resolve_exe(args.exe, args.game_dir)
    dec = Decoder()
    rows, bad = [], 0
    for spec in args.rva:
        name, rva_s = (spec.split("=", 1) if "=" in spec else (spec, spec))
        rva = int(rva_s, 16) if rva_s.lower().startswith("0x") else int(rva_s, 0)
        pat, delta, anchor, index, note = build_site_pattern(dec, pe, rva, max_len=args.max_len)
        # 三种结果都要区分开：唯一命中最好；多命中但能靠 index 定位是可用结果，
        # 不该和"根本定位不到"混为一谈（混了就会让人以为这条废了）。
        if not pat:
            tag = "!! "
            bad += 1
        elif "仍" in note:
            tag = "IDX"
        else:
            tag = "OK "
        print("[%s] 0x%-8X %-24s %s" % (tag, rva, name, note))
        if pat:
            print("            aob   = %s" % pat)
            print("            delta = %d（锚点 0x%X）  index = %d" % (delta, anchor, index))
            if not any(b <= rva < b + s for b, s, _u in pe.pdata()):
                print("            注：站点不在 .pdata 内（pdata 查不到它，只能靠这条 AOB）")
            rows.append({"rva": rva, "aob": pat, "delta": delta,
                         "index": index, "name": name})
    if args.emit_cpp:
        emit_cpp(rows, args.struct, args.array, args.fields,
                 note=args.note or "%s（%s）" % (os.path.basename(pe.path),
                                                pe.version_note()),
                 out_path=args.out)
    return 1 if bad else 0


def cmd_data(args):
    pe = resolve_exe(args.exe, args.game_dir)
    dec = Decoder()
    rows, bad = [], 0
    for spec in args.slot:
        if "=" not in spec:
            raise Fatal("--slot 格式应为 NAME=RVA")
        name, val = spec.split("=", 1)
        val = val.strip()
        target = int(val, 16) if val.lower().startswith("0x") else int(val, 0)
        refs = find_ref_instructions(dec, pe, target, prefer_lea=not args.no_lea)
        if not refs:
            print("[!! ] %-16s 0x%X 没有任何 RIP 相对指令引用它" % (name, target))
            bad += 1
            continue
        got = False
        for insn in refs[:args.try_refs]:
            pat, note = build_data_aob(dec, pe, insn,
                                       prepend=args.prepend, max_len=args.max_len)
            if not pat:
                print("[!! ] %-16s 引用 0x%X：%s" % (name, insn.address, note))
                continue
            hit, resolved, rnote = resolve_data_aob(pe, pat, args.index)
            ok = resolved == target
            print("[%s] %-16s 引用 0x%X（%s %s）%s" % (
                "OK " if ok else "!! ", name, insn.address,
                insn.mnemonic, insn.op_str, note))
            print("            aob  = %s" % pat)
            print("            解析 = 命中 0x%X -> 0x%X %s 0x%X" % (
                hit or 0, resolved or 0, "==" if ok else "!=", target))
            if rnote:
                print("            备注 = %s" % rnote)
            if ok:
                got = True
                # 数据槽没有 delta 可言：命中处就是那条引用指令，
                # 全局地址是运行期按 xx 现算的。所以不塞 delta，免得误导。
                rows.append({"rva": target, "aob": pat,
                             "index": args.index, "name": name})
                break
        if not got:
            bad += 1
    if args.emit_cpp:
        emit_cpp(rows, args.struct, args.array, args.fields,
                 note=args.note or "%s（%s）" % (os.path.basename(pe.path),
                                                pe.version_note()),
                 out_path=args.out)
    return 1 if bad else 0


def cmd_vice(args):
    """生成 vice 数组：目标函数体内每条**直接 call rel32（E8）**的 callIndex + callee AOB。

    产物直接对应 HookInfo.vices：{ callIndex, calleeAob }。
    只认 E8 —— FF 15（间接 call）与跳表不参与，因为运行时的 vice 判定也只认 E8。
    函数体范围取 .pdata（叶子函数可能没有条目，此时回退到遇填充即止）。
    """
    pe = resolve_exe(args.exe, args.game_dir)
    dec = Decoder()
    rva = int(args.rva, 16) if args.rva.lower().startswith("0x") else int(args.rva, 0)
    end = _function_end(pe, rva)
    if end is None or end <= rva:
        # 不在 .pdata：从 rva 起扫描，遇到连续填充（CC/90）即止
        end = rva + 2048
        raw = pe.read(rva, end - rva) or b""
        i = 0
        while i + 1 < len(raw):
            if raw[i] == 0xCC and raw[i + 1] == 0xCC:
                end = rva + i
                break
            i += 1
        print("      注：0x%X 不在 .pdata 内，函数体按填充边界估计（0x%X）" % (rva, end))
    raw = pe.read(rva, max(0, end - rva)) or b""
    if not raw:
        raise Fatal("0x%X 读不到字节" % rva)

    calls = []
    for insn in dec.md.disasm(raw, rva):
        if len(insn.bytes) != 5 or insn.bytes[0] != 0xE8:
            continue
        rel = int.from_bytes(insn.bytes[1:5], "little", signed=True)
        tgt = insn.address + 5 + rel
        sec = pe.section_of(tgt) if pe.in_image(tgt) else None
        if not sec or sec[0] != ".text":
            continue
        calls.append((insn.address, tgt))
        if len(calls) >= args.max_vices:
            break

    if not calls:
        print("[!! ] 0x%-8X 函数体内没有直接 call rel32（vice 用不上，只能靠 targetAob/RVA）"
              % rva)
        return 1

    rows, bad = [], 0
    for i, (at, tgt) in enumerate(calls, 1):
        pat, delta, anchor_rva, index, note = build_site_pattern(dec, pe, tgt, max_len=args.max_len)
        if not pat:
            bad += 1
        print("[%s] vice[%d] call@+0x%-4X -> 0x%-8X %s" % (
            "OK " if pat else "!! ", i, at - rva, tgt, note))
        if pat:
            print("            calleeAob = %s" % pat)
        rows.append({"index": i, "offset": at - rva, "target": tgt,
                     "calleeAob": pat or "", "note": note})

    if args.emit_cpp:
        lines = ["// %s（%s）" % (os.path.basename(pe.path), pe.version_note()),
                 "// 目标函数 0x%X：函数体内每条直接 call rel32 的目标 AOB" % rva,
                 "constexpr HookViceAob %s[] = {" % args.array]
        for r in rows:
            if not r["calleeAob"]:
                continue
            lines.append('    { %d, "%s" },   // +0x%X -> 0x%X'
                         % (r["index"], r["calleeAob"], r["offset"], r["target"]))
        lines.append("};")
        text = "\n".join(lines) + "\n"
        if args.out:
            with open(args.out, "w", encoding="utf-8", newline="\n") as f:
                f.write(text)
            print("      -> %s" % args.out)
        else:
            print()
            print(text, end="")
    return 1 if bad else 0


def cmd_check(args):
    pe = resolve_exe(args.exe, args.game_dir)
    items = parse_check_items(args.aob or [])

    cross = []
    for c in args.cross or []:
        if not os.path.isfile(c):
            raise Fatal("找不到 --cross 指定的 PE: %s" % c)
        cross.append(PEImage(c))

    bad = 0
    for name, aob, index in items:
        try:
            body, mask = parse_pattern(aob)
        except ValueError as exc:
            print("[!! ] %-22s %s" % (name, exc))
            bad += 1
            continue

        has_xx = any(t.lower() == "xx" for t in aob.split())
        hits = find_all(pe.text, body, mask, pe.text_va)

        if has_xx:
            hit, resolved, _note = resolve_data_aob(pe, aob, index or 1)
            ok = (resolved is not None
                  and pe.data_section_floor() <= resolved < pe.size_of_image)
            print("[%s] %-22s data hits=%-3d -> 0x%X%s" % (
                "OK " if ok else "!! ", name, len(hits), resolved or 0,
                "" if ok else "  (目标不在数据段)"))
        else:
            # index 给了就按"升序第 N 个"判定；没给则要求唯一命中 ——
            # 多命中说明这条 AOB 定位不到一个确定的位置，属于不合格。
            if index is not None:
                got = hits[index - 1] if index <= len(hits) else None
                ok = got is not None
                why = "" if ok else "  取不到第 %d 个（共 %d 处）" % (index, len(hits))
            elif len(hits) == 1:
                got = hits[0]
                ok = True
                why = ""
            else:
                got = None
                ok = False
                why = ("  命中 %d 处，无法确定位置（需要 index）" % len(hits)
                       if hits else "  一处都命中不了")
            print("[%s] %-22s site hits=%-3d%s%s" % (
                "OK " if ok else "!! ", name, len(hits),
                "" if got is None else " -> 0x%X" % got, why))

        # 跨映像：比"能不能定位"，也比"命中的相对顺序是否一致"
        for cpe in cross:
            chits = find_all(cpe.text, body, mask, cpe.text_va)
            if not check_cross_mapping(hits, chits, index):
                bad += 1
                print("       -> %s: %s" % (
                    os.path.basename(cpe.path),
                    describe_cross(hits, chits, index)))
            else:
                print("       -> %s: %s" % (
                    os.path.basename(cpe.path),
                    describe_cross(hits, chits, index)))
        if not ok:
            bad += 1
    print("\n合计 %d 条，%d 项有问题" % (len(items), bad))
    return 1 if bad else 0


def check_cross_mapping(hits, chits, index):
    """两版都定位得到、且落到"同一个"位置上，才算跨版本可用。

    多命中时（index 给了，或者两边都多命中）还要求【逐个位置位移一致】：
    命中集都按地址升序，如果第 k 个在另一版里对不上同一个位移，说明兄弟函数的
    顺序变了，取第 index 个就会落到别的函数上 —— 这种必须报出来，不能只看数量。
    """
    if index is not None:
        if len(hits) < index or len(chits) < index:
            return False
    elif not (len(hits) == 1 and len(chits) == 1):
        return False
    if len(hits) == len(chits) and len(hits) > 1:
        deltas = {c - h for h, c in zip(hits, chits)}
        if len(deltas) != 1:
            return False        # 顺序/对应关系不一致
    return True


def describe_cross(hits, chits, index):
    if not chits:
        return "一处都命中不了 —— 不可复用"
    if index is not None and len(chits) < index:
        return "命中 %d 处，取不到第 %d 个 —— 不可复用" % (len(chits), index)
    if len(hits) == len(chits):
        deltas = [c - h for h, c in zip(hits, chits)]
        if len(set(deltas)) == 1:
            nth = (" 第 %d 个" % index) if index is not None else ""
            return "命中 %d 处，位移 %+#x%s —— 可复用" % (len(chits), deltas[0], nth)
        return "命中 %d 处但逐项位移不一致（%s）—— 顺序变了，不可复用" % (
            len(chits), ", ".join("%+#x" % d for d in deltas))
    if len(chits) == 1 and len(hits) == 1:
        return "唯一命中，位移 %+#x —— 可复用" % (chits[0] - hits[0])
    return "命中 %d 处（本映像 %d 处）—— 数量对不上，不可复用" % (len(chits), len(hits))


def cmd_decode(args):
    pe = resolve_exe(args.exe, args.game_dir)
    dec = Decoder()
    rva = int(args.rva, 16) if args.rva.lower().startswith("0x") else int(args.rva, 0)
    if args.anchor:
        start = (int(args.anchor, 16) if args.anchor.lower().startswith("0x")
                 else int(args.anchor, 0))
    else:
        start, _ = find_instruction_start(dec, pe, rva)
        if start is None:
            raise Fatal("定位不到覆盖 0x%X 的指令起点，请用 --anchor" % rva)
    print("%s（%s）" % (pe.path, pe.version_note()))
    print("锚点 0x%X，站点 0x%X，delta=%d\n" % (start, rva, rva - start))
    off = 0
    for insn in dec.at(pe, start, args.count):
        mask = instruction_mask(insn, pe)
        marked = " ".join(("%02X" % b) if m == 0xFF else "??"
                          for b, m in zip(insn_bytes(pe, insn), mask))
        star = " <== 站点" if insn.address <= rva < insn.address + insn.size else ""
        print("+%03X 0x%X  %-30s %s%s" % (
            off, insn.address, "%s %s" % (insn.mnemonic, insn.op_str), marked, star))
        off += insn.size
    return 0


# ============================================================================
# CLI
# ============================================================================
def build_parser():
    p = argparse.ArgumentParser(
        prog="aobgen.py", description="从 PE 生成/校验 AOB 特征码",
        formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--exe", help="目标 PE（默认按游戏目录自动找）")
        sp.add_argument("--game-dir", help="游戏根目录（默认注册表/环境变量自动发现）")
        sp.add_argument("--max-len", type=int, default=SITE_AOB_COMFORT,
                        help="AOB 最大字节数")

    def cpp_out(sp):
        sp.add_argument("--emit-cpp", action="store_true",
                        help="把结果输出成 C++ 表（默认只打印明细）")
        sp.add_argument("--struct", default="AobEntry",
                        help="C++ 结构体名（默认 AobEntry）")
        sp.add_argument("--array", default="kAobs",
                        help="C++ 数组名（默认 kAobs）")
        sp.add_argument("--fields", default="rva aob delta index name",
                        help="输出哪些字段、按什么顺序（可选：%s）"
                             % " ".join(CPP_FIELDS))
        sp.add_argument("--note", default="",
                        help="C++ 头部注释（默认写映像名与版本指纹）")
        sp.add_argument("--out", help="写入文件（默认只打印）")

    sp = sub.add_parser("site", help="站点 AOB：命中 + delta = 目标")
    common(sp)
    cpp_out(sp)
    sp.add_argument("--rva", nargs="+", required=True,
                    help="站点 RVA，可写成 NAME=0xRVA")
    sp.set_defaults(func=cmd_site)

    sp = sub.add_parser("data", help="数据槽 AOB：| 分段 + xx xx xx xx")
    common(sp)
    cpp_out(sp)
    sp.add_argument("--slot", action="append", required=True,
                    help="NAME=RVA，RVA 是全局变量地址")
    sp.add_argument("--no-lea", action="store_true", help="不优先挑 lea 引用")
    sp.add_argument("--try-refs", type=int, default=8, help="最多试几条引用指令")
    sp.add_argument("--prepend", type=int, default=4,
                    help="唯一性不足时向前补几条指令")
    sp.add_argument("--index", type=int, default=1, help="命中不唯一时取第几个")
    sp.set_defaults(func=cmd_data)

    sp = sub.add_parser("vice", help="vice 数组：函数体内每条直接 call 的 callee AOB")
    common(sp)
    sp.add_argument("--rva", required=True, help="目标函数 RVA")
    sp.add_argument("--max-vices", type=int, default=8, help="最多输出几条（默认 8）")
    sp.add_argument("--emit-cpp", action="store_true",
                    help="输出 HookViceAob 数组（默认只打印明细）")
    sp.add_argument("--array", default="kVices", help="C++ 数组名（默认 kVices）")
    sp.add_argument("--out", help="写入文件（默认只打印）")
    sp.set_defaults(func=cmd_vice)

    sp = sub.add_parser("check", help="核对现成的 AOB（文本输入）")
    common(sp)
    sp.add_argument("--aob", action="append", required=True, metavar="TEXT",
                    help="一行一条，可重复：AOB / 名字=AOB / AOB@index / 名字=AOB@index")
    sp.add_argument("--cross", action="append", metavar="PE",
                    help="另外拿这个 PE 复验命中位置是否对得上（可重复）")
    sp.set_defaults(func=cmd_check)

    sp = sub.add_parser("decode", help="反汇编并展示指令边界与 mask")
    common(sp)
    sp.add_argument("--rva", required=True)
    sp.add_argument("--anchor", help="手工指定指令起点")
    sp.add_argument("--count", type=int, default=8)
    sp.set_defaults(func=cmd_decode)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except Fatal as exc:
        print("错误：%s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
