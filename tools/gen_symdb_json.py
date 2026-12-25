#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gen_symdb_json.py - IDA 导出素材 + 配套映像 -> symdb JSON

全部输入由参数显式给出，脚本内部不猜游戏目录、没有默认路径。

    python gen_symdb_json.py \
        --dem <prefix>_DemangledFunctions.txt \
        --man <prefix>_MangledFunctions.txt \
        --asm <prefix>_rdata.asm \
        --image <配套 PE> \
        --out <输出 JSON> \
        [--demumble <demumble.exe>] [--verify]

素材格式（IDA 的 "Function name / Segment / Start / Length" 导出）：

    Function name<TAB>Segment<TAB>Start<TAB>Length
    AssetCooker::BufferedLogger::~BufferedLogger(void)<TAB>.text<TAB>000000014002AA90<TAB>00000068

输出结构与 tools/CivilizationVI.symdb.json 一致：

    {"version": 4, "baseSizeOfImage": "0x...", "pdataCount": N, "symbols": [...]}


关键规则
--------
1. vtable 的槽数量与标签名来自 asm：
     标签行（16 位 hex 地址 + 标签名 + "dq offset ..."）才算一个 vtable；
     从该行起向后数连续的 "dq offset" 行，遇到下一个标签即止。
     "dq offset" 以行内容开头判定（行首地址可有可无）。
2. 槽里的函数 RVA 从 --image 实时读取，不信任 asm 里的文本。
3. 过滤：至少一个槽落在映像 .text 内才保留（一个函数指针都没有的不可能是 vtable）。
4. demangled 去参数：从后往前数括号配对，计数归零处即参数表起点。
   先保护 operator() / operator[] / operator new 等含括号的运算符名。
5. demangled 与 mangled 相同 -> mangled 留空；mangled 是 IDA 自动名（sub_*）
   或跳转桩前缀（j_）先剥掉再判断。
6. demangled 仍是 mangled 形态（IDA 没 demangle）时，用 demumble 修一次，
   失败退化 sub_0x<RVA>。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import struct
import subprocess

JSON_VERSION = 4

DRM_SECTION = b".bind"


# ============================================================================
# 一、名字处理
# ============================================================================

OP_PROTECT = [
    ("operator()", "@OPP@"),
    ("operator[]", "@OPB@"),
    ("operator new[]", "@OPNEWA@"),
    ("operator delete[]", "@OPDELA@"),
    ("operator new", "@OPNEW@"),
    ("operator delete", "@OPDEL@"),
    ("operator ", "@OPSP@"),
]


def strip_params(name):
    """从后往前找第一对最外层平衡括号（参数表）去掉。

    operator() 这类名字自带括号，先替换成占位符再数，否则会被当成参数表吃掉。
    """
    if not name:
        return name
    s = name
    for k, v in OP_PROTECT:
        s = s.replace(k, v)
    depth = 0
    start = -1
    i = len(s) - 1
    while i >= 0:
        c = s[i]
        if c == ")":
            depth += 1
        elif c == "(":
            depth -= 1
            if depth == 0:
                start = i
                break
        i -= 1
    out = s[:start].rstrip() if start != -1 else s
    for k, v in reversed(OP_PROTECT):
        out = out.replace(v, k)
    return out


def strip_ida_suffix(name):
    """去掉 IDA 为去重加的 _ / _N 后缀。"""
    n = name
    while True:
        m = re.search(r"_\d+$", n)
        if m:
            n = n[:m.start()]
            continue
        if n.endswith("_"):
            n = n[:-1]
            continue
        break
    return n


def strip_thunk_prefix(name):
    """去掉 IDA 给跳转桩加的 j_ 前缀。"""
    while name.startswith("j_"):
        name = name[2:]
    return name


def is_mangled(name):
    """粗判是否是未 demangle 的符号。"""
    return name.startswith("?") or name.startswith("_Z") or name.startswith("__Z")


# ============================================================================
# 二、PE 读取
# ============================================================================

class Image:
    """最小 PE 解析：按 RVA 读 qword、取段布局、算去 DRM 的 SizeOfImage。"""

    def __init__(self, path):
        self.path = os.path.abspath(path)
        with open(self.path, "rb") as f:
            self.data = f.read()
        d = self.data
        if d[:2] != b"MZ":
            raise SystemExit("%s 不是 PE 文件" % path)
        e = struct.unpack_from("<I", d, 0x3C)[0]
        if d[e:e + 4] != b"PE\0\0":
            raise SystemExit("%s 缺少 PE 签名" % path)
        fh = e + 4
        self.timestamp = struct.unpack_from("<I", d, fh + 4)[0]
        nsec = struct.unpack_from("<H", d, fh + 2)[0]
        opt = fh + 20
        optsz = struct.unpack_from("<H", d, fh + 16)[0]
        magic = struct.unpack_from("<H", d, opt)[0]
        if magic == 0x20B:
            self.image_base = struct.unpack_from("<Q", d, opt + 24)[0]
            self.ndir_off = opt + 108
        elif magic == 0x10B:
            self.image_base = struct.unpack_from("<I", d, opt + 28)[0]
            self.ndir_off = opt + 92
        else:
            raise SystemExit("%s 未知 OptionalHeader magic 0x%X" % (path, magic))
        self.size_of_image = struct.unpack_from("<I", d, opt + 56)[0]
        self.alignment = struct.unpack_from("<I", d, opt + 32)[0]

        so = opt + optsz
        self.sections = []       # (name, va, vsize, rawsize, rawptr)
        for i in range(nsec):
            b = so + i * 40
            name = d[b:b + 8].rstrip(b"\0").decode("latin-1")
            vs, va, rs, rp = struct.unpack_from("<IIII", d, b + 8)
            self.sections.append((name, va, vs, rs, rp))

        tx = self.section(".text")
        if tx is None:
            raise SystemExit("%s 没有 .text 段" % path)
        self.text_lo = self.image_base + tx[1]
        self.text_hi = self.text_lo + tx[2]
        # ndir_off 指向 NumberOfRvaAndSizes（4 字节），数据目录从 +4 开始
        self.pdata_count = struct.unpack_from("<II", d, self.ndir_off + 4 + 3 * 8)[1] // 12

    def section(self, name):
        for s in self.sections:
            if s[0] == name:
                return s
        return None

    def read_qword(self, rva):
        """按 RVA 读 8 字节；RVA 不在任何已映射段内返回 None。"""
        for name, va, vs, rs, rp in self.sections:
            if va <= rva < va + max(vs, rs):
                off = rp + (rva - va)
                if off + 8 <= len(self.data):
                    return struct.unpack_from("<Q", self.data, off)[0]
                return None
        return None

    def in_text(self, value):
        return value is not None and self.text_lo <= value < self.text_hi

    def normalized_size_of_image(self):
        """去 DRM 视图的 SizeOfImage：剥掉末尾连续的 .bind 段后重算。

        必须与运行时 SymbolMatch::NormalizedSizeOfImage 同规则，否则会退化成
        "逐条比 pdata 表"的慢路径。
        """
        original = self.size_of_image
        if not self.alignment or not self.sections:
            return original

        def is_drm(s):
            return s[0].encode("latin-1") == DRM_SECTION

        keep = len(self.sections) - 1
        if keep < 0 or not is_drm(self.sections[keep]):
            return original
        while keep > 0 and is_drm(self.sections[keep]):
            keep -= 1
        if is_drm(self.sections[keep]):
            return original
        last = self.sections[keep]
        end = last[1] + max(last[2], last[3])
        aligned = (end + self.alignment - 1) // self.alignment * self.alignment
        return original if aligned >= original else aligned


# ============================================================================
# 三、函数名表格
# ============================================================================

def read_func_table(path):
    """读 IDA 的名称导出：Function name<TAB>Segment<TAB>Start<TAB>Length"""
    rows = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) < 4:
                continue
            name = parts[0].strip()
            seg = parts[1].strip()
            if not name or name == "Function name":
                continue
            try:
                start = int(parts[2].strip(), 16)
                size = int(parts[3].strip(), 16)
            except ValueError:
                continue
            rows.append((name, seg, start, size))
    return rows


# ============================================================================
# 四、.rdata asm -> vtable
# ============================================================================

RE_ADDR = re.compile(r"^([0-9A-Fa-f]{16})\s+(.*)$")
RE_ORG = re.compile(r"^\s*;\s*org\s+([0-9A-Fa-f]+)h\s*$")
# 兼容两种 IDA 导出：符号式 "dq offset <name>" 与原始式 "dq <hex>h"/"dq <dec>"。
# 槽值一律以 --image 实读为准（见 build），asm 只用于识别标签与数槽。
RE_DQ_VAL = r"(?:offset\b|[0-9A-Fa-f]+h\b|\d+\b)"
RE_LABEL_DQ = re.compile(r"^(\S+)\s+dq\s+" + RE_DQ_VAL)
RE_DQ_OFFSET = re.compile(r"^dq\s+" + RE_DQ_VAL)
# 新素材数据行无地址前缀：地址编码在 IDA 自动名标签里（off_140F9D0A8 等＝完整 EA），
# 且布局连续。用自动名作锚点校正 + 按指令尺寸推进 cur，恢复每条数据的真实地址。
RE_AUTO_ADDR = re.compile(r"^(?:off|qword|dword|byte|word|sub|loc|unk|stru|asc|flt|dbl|xmmword|oword|ptr|func|locret|jpt)_([0-9A-Fa-f]+)$")
RE_DATA_LINE = re.compile(r"^(?:(\S+)\s+)?(dq|dd|dw|db)\b")
DIR_SIZE = {"dq": 8, "dd": 4, "dw": 2, "db": 1}


def collect_asm_items(path):
    """把 asm 归一成 [(addr, label, is_dq)]，并恢复每条数据的真实地址。

    地址来源（优先级）：";org XXXXXXXXh" 种子 / 16 位 hex 地址前缀 /
    IDA 自动名标签内嵌的完整 EA（off_140F9D0A8 等）。其余按指令尺寸
    （dq=8/dd=4/dw=2/db=1）从上一个地址连续推进；自动名锚点随时校正漂移。
    兼容符号式 "dq offset <name>" 与原始式 "dq <hex>h" 两种导出。
    """
    items = []
    cur = None
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if not line.strip():
                continue
            m = RE_ORG.match(line)
            if m:
                cur = int(m.group(1), 16)
                continue
            m = RE_ADDR.match(line)
            if m:
                cur = int(m.group(1), 16)
                rest = m.group(2).strip()
            else:
                rest = line.strip()
            if rest.startswith(";"):
                continue
            m = RE_DATA_LINE.match(rest)
            if m:
                label, directive = m.group(1), m.group(2)
                if label:
                    am = RE_AUTO_ADDR.match(label)
                    if am:
                        cur = int(am.group(1), 16)
                is_dq = (directive == "dq")
                items.append((cur, label if is_dq else None, is_dq))
                if cur is not None:
                    cur += DIR_SIZE[directive]
                continue
            items.append((cur, None, False))
    return items


def scan_vtables(items):
    """标签 + dq offset 起头 => vtable；向后数连续 dq offset，遇下一个标签即止。"""
    out = []
    i, n = 0, len(items)
    while i < n:
        addr, label, ok = items[i]
        if label and ok:
            count = 1
            j = i + 1
            while j < n and items[j][2]:
                if items[j][1]:
                    break
                count += 1
                j += 1
            out.append((addr, label, count))
            i = j
        else:
            i += 1
    return out


def vtable_demangled(label):
    """??_7Foo@Bar@@6B@  ->  Bar::Foo::vftable

    其余标签（off_xxx / TlsDirectory / funcs_xxx ...）原样保留。
    """
    if not label.startswith("??_7"):
        return label
    s = label[4:]
    if s.endswith("@@6B@"):
        s = s[:-5]
    parts = [p for p in s.split("@") if p]
    if not parts:
        return label
    return "::".join(reversed(parts)) + "::vftable"


# ============================================================================
# 五、主流程
# ============================================================================

def uniq_closure():
    used = set()

    def uniq(name):
        if not name:
            return name
        if name not in used:
            used.add(name)
            return name
        k = 1
        while "%s_%d" % (name, k) in used:
            k += 1
        s = "%s_%d" % (name, k)
        used.add(s)
        return s

    return uniq


def fix_undemangled(names, demumble):
    """对仍是 mangled 形态的名字跑一次 demumble 或 llvm-undname，返回 {原名: 修复后}。"""
    if not names or not demumble:
        return {}
    exe = demumble if os.path.isfile(demumble) else shutil.which(demumble)
    if not exe:
        return {}
    is_llvm_undname = "llvm-undname" in os.path.basename(exe).lower()
    cmd = [exe, "--no-access-specifier", "--no-calling-convention", "--no-member-type"] if is_llvm_undname else [exe]
    try:
        proc = subprocess.run(cmd, input="\n".join(names) + "\n",
                              capture_output=True, text=True, timeout=600)
    except Exception as e:                       # noqa: BLE001
        print("  ! demumble 失败：%s" % e)
        return {}
    out = {}
    lines = proc.stdout.splitlines()
    if is_llvm_undname:
        i = 0
        for src in names:
            while i < len(lines) and lines[i] != src:
                i += 1
            if i + 1 < len(lines) and lines[i + 1] and not lines[i + 1].startswith("error:"):
                if lines[i + 1] != src:
                    out[src] = lines[i + 1]
                i += 2
            else:
                i += 1
    else:
        for src, dst in zip(names, lines):
            if dst and dst != src:
                out[src] = dst
    return out


def _is_build_path(text):
    """编译机绝对路径（G:\BuildAgent\work\<hash>\...）：每次构建都不同，不参与匹配。"""
    t = (text or "").lower()
    return t.startswith("g:\\buildagent\\") or t.startswith("g:/buildagent/")


def read_func_strings(path):
    """读 export_materials 的 <prefix>_FuncStrings.json：{rva_hex: [按序字符串]}。缺省返回 {}。"""
    if not path or not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def build(dem_path, man_path, asm_path, image_path, out_path, demumble=None,
          strings_path=None, verbose=True):
    for p in (dem_path, man_path, asm_path):
        if not os.path.isfile(p):
            raise SystemExit("缺少素材：%s" % p)

    img = Image(image_path)
    base = img.image_base

    if verbose:
        print("== %s" % os.path.basename(image_path))
        print("   ImageBase=%#X  .text=%#X..%#X" % (base, img.text_lo, img.text_hi))

    # ---- 函数 ----
    dem_rows = read_func_table(dem_path)
    man_rows = read_func_table(man_path)
    mangled_by_addr = {start: name for name, seg, start, size in man_rows}

    need_fix = [n for n, _s, _st, _sz in dem_rows if is_mangled(n)]
    fixed = fix_undemangled([strip_ida_suffix(n) for n in need_fix], demumble)
    if verbose and need_fix:
        print("   demumble: 待修复 %d, 成功 %d" % (len(need_fix), len(fixed)))

    uniq = uniq_closure()
    symbols = []
    for name, seg, start, size in dem_rows:
        if seg != ".text":
            continue
        dem = name
        if is_mangled(dem):
            dem = fixed.get(strip_ida_suffix(dem), "")
        dem = strip_params(dem)
        if not dem:
            dem = "sub_0x%X" % (start - base)

        man = mangled_by_addr.get(start, "")
        if man == name:                 # 两表该行相同 -> 没有真 mangled
            man = ""
        man = strip_thunk_prefix(man)
        if man.startswith("sub_"):      # IDA 自动名，不是真 mangled
            man = ""
        if man and dem == man:
            man = ""

        symbols.append({
            "demangled": uniq(dem),
            "mangled": man,
            "rva": "0x%X" % (start - base),
            "kind": "function",
            "size": size,
        })

    if verbose:
        print("   函数: %d（有 mangled %d）" % (
            len(symbols), sum(1 for s in symbols if s["mangled"])))

    # ---- vtable ----
    items = collect_asm_items(asm_path)
    raw_vt = scan_vtables(items)

    kept = dropped = dropped_slots = total_slots = 0
    for addr, label, count in raw_vt:
        if addr is None:
            dropped += 1
            dropped_slots += count
            continue
        rva = addr - base
        slots = []
        inside = 0
        for k in range(count):
            value = img.read_qword(rva + 8 * k)
            frva = (value - base) if (value is not None and base <= value < base + img.size_of_image) else 0
            slots.append({"offset": k * 8, "funcRva": "0x%X" % frva})
            if img.in_text(value):
                inside += 1
        if inside == 0:             # 一个函数指针都没有的不可能是 vtable
            dropped += 1
            dropped_slots += count
            continue
        kept += 1
        total_slots += count
        symbols.append({
            "demangled": uniq(vtable_demangled(label)),
            "mangled": label if label.startswith("??_7") else "",
            "rva": "0x%X" % rva,
            "kind": "vtable",
            "slotCount": count,
            "slots": slots,
        })

    if verbose:
        print("   vtable: 保留 %d（槽 %d），丢弃 %d（槽 %d）" % (
            kept, total_slots, dropped, dropped_slots))

    # ---- 字符串表 + 每函数按序 strRefs（可选素材，附加字段，version 不变）----
    str_table, str_index = [], {}
    func_strings = read_func_strings(strings_path)
    if func_strings:
        for s in symbols:
            if s["kind"] != "function":
                continue
            strs = func_strings.get(s["rva"][2:].upper())
            if not strs:
                continue
            # 编译机路径（assert/__FILE__ 带进来的 G:\BuildAgent\...）每次构建都变，
            # 对匹配没有任何价值：新版本里它永远不存在，只会白占字符串表。
            strs = [t for t in strs if not _is_build_path(t)]
            if not strs:
                continue
            idxs = []
            for t in strs:
                if t not in str_index:
                    str_index[t] = len(str_table)
                    str_table.append(t)
                idxs.append(str_index[t])
            s["strRefs"] = idxs
        if verbose:
            print("   字符串: 表 %d 条，挂到 %d 个函数" % (
                len(str_table), sum(1 for s in symbols if "strRefs" in s)))

    obj = {
        "version": JSON_VERSION,
        "baseSizeOfImage": "0x%X" % img.normalized_size_of_image(),
        "pdataCount": img.pdata_count,
        "symbols": symbols,
    }
    if str_table:
        obj["strings"] = str_table
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)

    if verbose:
        print("   -> %s" % out_path)
        print("      symbols=%d  baseSizeOfImage=%s  pdataCount=%d" % (
            len(symbols), obj["baseSizeOfImage"], obj["pdataCount"]))
    return obj


def verify(obj, image_path):
    """自检：槽数与 slots 长度一致、名字不重复、槽指向 .text 的比例。"""
    img = Image(image_path)
    base = img.image_base
    funcs = [s for s in obj["symbols"] if s["kind"] == "function"]
    vts = [s for s in obj["symbols"] if s["kind"] == "vtable"]
    total = inside = 0
    for vt in vts:
        assert vt["slotCount"] == len(vt["slots"]), \
            "%s: slotCount %d != %d slots" % (vt["demangled"], vt["slotCount"], len(vt["slots"]))
        for k, sl in enumerate(vt["slots"]):
            assert sl["offset"] == k * 8, "%s: slot %d offset %d" % (
                vt["demangled"], k, sl["offset"])
            total += 1
            if img.in_text(base + int(sl["funcRva"], 16)):
                inside += 1
    names = [s["demangled"] for s in obj["symbols"]]
    dup = len(names) - len(set(names))
    print("   自检: function=%d vtable=%d slot=%d in-text=%.1f%% dup=%d" % (
        len(funcs), len(vts), total, 100.0 * inside / max(1, total), dup))
    assert dup == 0, "存在重名符号"


def main():
    ap = argparse.ArgumentParser(
        description="IDA 导出素材 + 配套映像 -> symdb JSON",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="例：\n"
               "  gen_symdb_json.py --dem dx11_DemangledFunctions.txt "
               "--man dx11_MangledFunctions.txt --asm dx11_rdata.asm "
               "--image CivilizationVI.exe --out CivilizationVI.symdb.json --verify\n")
    ap.add_argument("--dem", required=True, help="DemangledFunctions.txt")
    ap.add_argument("--man", required=True, help="MangledFunctions.txt")
    ap.add_argument("--asm", required=True, help="rdata.asm")
    ap.add_argument("--image", required=True, help="配套 PE 映像（读 vtable 槽值）")
    ap.add_argument("--out", required=True, help="输出 JSON")
    ap.add_argument("--demumble", help="demumble 或 llvm-undname 路径/命令名（可选；不给则未 demangle 的名字退化成 sub_0x）")
    ap.add_argument("--strings", help="FuncStrings.json（可选；export_materials 产出，加字符串表+strRefs）")
    ap.add_argument("--verify", action="store_true", help="生成后自检")
    args = ap.parse_args()

    obj = build(args.dem, args.man, args.asm, args.image, args.out, args.demumble, args.strings)
    if args.verify:
        verify(obj, args.image)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
