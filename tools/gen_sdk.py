#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gen_sdk.py — Civ6 SDK 绑定生成工具链（整合版）。

把原先散落的 map_symbols / map_index / gen_api / coverage / gap / gen_bind /
gen_header 七个脚本合并为一个带子命令的 CLI，共享同一套核心（map 解析、签名
切分、rva_to_symbol 解析）。

数据流：
    .map（编译器产物，签名权威，旧版 RVA）
      └─ symbols / index ──> idx.json（按类归组）
           ├─ api      各类成员函数表
           ├─ coverage 某类成员能被 Loader 符号库解析的比例
           ├─ gap      找未绑定但值得做的类（方法>=8 且覆盖>=60%）
           ├─ bind     生成绑定头的数据（只收 symdb 能解析的）+ .json 侧车
           └─ header   生成可读 C++ 头片段

子命令：
    gen_sdk.py symbols [FILTER]                 解析 map -> [{rva,mangled,demangled}]
    gen_sdk.py index [--out P] [--stdout]       按类归组 -> idx.json（默认 %TEMP%/idx.json）
    gen_sdk.py api --class C [--max N] [--json] 成员函数表
    gen_sdk.py coverage --class C [--all]       symdb 覆盖率
    gen_sdk.py gap                              未绑定候选类
    gen_sdk.py bind --class C --out P [...]     绑定数据 + P.json
    gen_sdk.py header --class C [--limit N]     头片段

注意：map 是【旧版本】产物，RVA 需经 rva_to_symbol 对当前版本矫正后才能写进代码
（见 AGENTS.md）。签名（demangled）才是权威。
"""
from __future__ import annotations
import argparse, collections, glob, json, os, re, shutil, subprocess, sys

TOOLS = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(TOOLS)
MAP = os.environ.get("CIV6_MAP", r"E:\IDA\Win64old\GameCore_XP2_FinalRelease.map")


def _find_demangler():
    env_p = os.environ.get("CIV6_DEMUMBLE")
    if env_p:
        return env_p
    for cand in ("demumble", "llvm-undname", "undname"):
        found = shutil.which(cand)
        if found:
            return found
    return "llvm-undname"


def _find_rva_to_symbol():
    env_p = os.environ.get("CIV6_RVA_TO_SYMBOL")
    if env_p and os.path.isfile(env_p):
        return env_p
    return os.path.join(TOOLS, "rva_to_symbol.py")


DEMUMBLE = _find_demangler()
R2S = _find_rva_to_symbol()
IDX = os.path.join(os.environ.get("TEMP", "/tmp"), "idx.json")
SDK_INCLUDE = os.environ.get("CIV6_SDK_INCLUDE", r"E:\WorkSpace\Civ6\Civ6DllMods\include")
CALLING = ("__cdecl", "__thiscall", "__fastcall", "__stdcall", "__vectorcall")


# ===========================================================================
# 核心：map 解析
# ===========================================================================
# 形如:  0001:008f72a0       ??$DefaultMakeObject@...  00000001808f82a0 f i _....obj
LINE = re.compile(r"^\s+([0-9a-f]{4}):([0-9a-f]{8})\s+(\S+)\s+([0-9a-f]{16})\s+(.*)$")

def parse_map(path):
    out = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            m = LINE.match(line)
            if not m:
                continue
            seg, off, sym, base, rest = m.groups()
            if seg != "0001":       # 只要 .text
                continue
            if not sym.startswith("?"):
                continue
            out.append((int(off, 16), sym))
    return out

def demangle_batch(syms):
    if not syms:
        return []
    p = subprocess.run([DEMUMBLE], input="\n".join(syms) + "\n", capture_output=True,
                       text=True, encoding="utf-8", errors="replace")
    if "llvm-undname" in os.path.basename(DEMUMBLE).lower():
        lines = p.stdout.splitlines()
        out = []
        i = 0
        for s in syms:
            while i < len(lines) and lines[i] != s:
                i += 1
            if i + 1 < len(lines) and not lines[i + 1].startswith("error:"):
                out.append(lines[i + 1])
                i += 2
            else:
                out.append(s)
                i += 1
        return out
    return p.stdout.splitlines()

def owner_of(dem):
    # "class std::shared_ptr<...> __cdecl Foo::Bar<...>(args)" -> __cdecl 之后、首个 '(' 之前
    m = re.search(r"__[a-z]+ ([^(]+)\(", dem)
    return m.group(1).strip() if m else None

def build_index(map_path):
    syms = parse_map(map_path)
    dem = demangle_batch([s for _, s in syms])
    groups = collections.defaultdict(list)
    for (rva, sym), d in zip(syms, dem):
        o = owner_of(d)
        if not o:
            continue
        groups[o].append({"rva": rva, "mangled": sym, "demangled": d})
    return dict(groups)

def load_idx(path=IDX):
    return json.load(open(path, encoding="utf-8"))


# ===========================================================================
# 核心：签名切分（原 gen_api）
# ===========================================================================
def strip_qualifiers(d):
    d = d.strip()
    for c in CALLING:
        d = d.replace(c + " ", "")
    return d

def find_params_open(s):
    """深度 0 的首个 '(' 下标；没有则 -1。深度按 <> 计（模板实参）。"""
    depth = 0
    for i, ch in enumerate(s):
        if ch == "<":
            depth += 1
        elif ch == ">":
            depth = max(0, depth - 1)
        elif ch == "(" and depth == 0:
            return i
    return -1

def split_owner_method(head):
    """从右往左在深度 0 找 '::'，切出 owner_full 与 method。"""
    depth = 0
    for i in range(len(head) - 1, 1, -1):
        ch = head[i]
        if ch == ">":
            depth += 1
        elif ch == "<":
            depth -= 1
        elif ch == ":" and depth == 0 and head[i-1] == ":":
            return head[:i-1].strip(), head[i+1:].strip()
    return None, None

def split_sig(dem):
    """-> (access, ret, owner, method, params) 或 None。"""
    d = strip_qualifiers(dem)
    po = find_params_open(d)
    if po < 0:
        return None
    head, params = d[:po], d[po:]
    m = re.match(r"^(?:(public|private|protected):\s*)?(?:virtual\s+|static\s+)*", head)
    access = (m.group(1) or "") if m else ""
    body = head[m.end():].strip() if m else head
    owner_full, method = split_owner_method(body)
    if not owner_full or not method:
        return None
    # owner_full 左混返回类型：从右往左第一个深度 0 空格即「返回类型 | owner」分界
    depth = 0
    cut = -1
    for i in range(len(owner_full) - 1, -1, -1):
        ch = owner_full[i]
        if ch == ">":
            depth += 1
        elif ch == "<":
            depth -= 1
            if depth < 0:
                return None
        elif ch == " " and depth == 0:
            cut = i
            break
    if cut < 0:
        ret, owner = "", owner_full
    else:
        ret = owner_full[:cut].strip()
        owner = owner_full[cut+1:].strip()
    if not owner or "::" not in owner:
        return None
    return (access, ret, owner, method, params)

def class_rows(idx, cls):
    """索引里 owner==cls 的条目，附签名切分，按 RVA 排序。-> [(entry, sig)]"""
    rows = []
    for _k, v in idx.items():
        for e in v:
            s = split_sig(e["demangled"])
            if s and s[2] == cls:
                rows.append((e, s))
    rows.sort(key=lambda r: r[0]["rva"])
    return rows


# ===========================================================================
# 核心：rva_to_symbol 解析
# ===========================================================================
def resolve_rva(symbol):
    p = subprocess.run([R2S, "-gamecore", "symbol", symbol],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    if "not found" in p.stdout:
        return None
    for line in p.stdout.splitlines():
        line = line.strip()
        if line.startswith("rva:"):
            return int(line.split(":")[1].strip(), 16)
    return None

def resolve_batch(syms, chunk=30):
    out = {}
    syms = list(syms)
    for i in range(0, len(syms), chunk):
        p = subprocess.run([R2S, "-gamecore", "symbol"] + syms[i:i+chunk],
                           capture_output=True, text=True, encoding="utf-8", errors="replace")
        cur = None
        for line in p.stdout.splitlines():
            s = line.strip()
            if s.endswith(": not found"):
                out[s[:-len(": not found")]] = None; cur = None; continue
            if not line.startswith(" ") and s and not s.startswith((
                    "rva:", "kind:", "demangled:", "mangled:", "size:", "vtable")):
                cur = s; out.setdefault(cur, None); continue
            if s.startswith("rva:") and cur:
                out[cur] = int(s.split(":")[1].strip(), 16)
    return out


# ===========================================================================
# bind 辅助（原 gen_bind）
# ===========================================================================
TYPE_MAP = [
    (r"\bclass std::shared_ptr<class (\w+)>", r"std::shared_ptr<\1>"),
    (r"\bclass std::vector<class (\w+), ?(?:struct )?GameEffects::Memory::Allocator<class \1>>", r"std::vector<\1>"),
    (r"\bclass std::basic_string<char, ?struct std::char_traits<char>, ?class std::allocator<char> ?>", r"std::string"),
    (r"\bclass ", ""),
    (r"\bstruct ", ""),
    (r"\benum ", ""),
]

def norm(t):
    t = t.strip()
    for pat, rep in TYPE_MAP:
        t = re.sub(pat, rep, t)
    t = t.replace("__int64", "int64_t").replace("__int32", "int32_t")
    t = t.replace("unsigned int", "uint32_t").replace("unsigned __int64", "uint64_t")
    t = t.replace("unsigned char", "uint8_t").replace("char", "char")
    return t.strip()

def split_params(params):
    """'(a, b, c)' -> ['a','b','c']，按深度切。"""
    inner = params.strip()
    if inner.startswith("("):
        inner = inner[1:]
    if inner.endswith(")"):
        inner = inner[:-1]
    if inner.strip() in ("void", ""):
        return []
    out, depth, cur = [], 0, ""
    for ch in inner:
        if ch in "<([":
            depth += 1
        elif ch in ">)]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip()); cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out

def clean(dem):
    """demangled -> 可读 C++ 声明行（原 gen_header）。"""
    d = dem.replace("class ", "").replace("struct ", "").replace("enum ", "")
    d = d.replace("__cdecl ", "").replace("__thiscall ", "").replace("__fastcall ", "").replace("__stdcall ", "")
    return d


# ===========================================================================
# 子命令
# ===========================================================================
def cmd_symbols(a):
    syms = parse_map(a.map)
    print(f"parse: {len(syms)}", file=sys.stderr)
    if a.filter:
        syms = [(r, s) for r, s in syms if a.filter in s]
        print(f"filter '{a.filter}': {len(syms)}", file=sys.stderr)
    dem = demangle_batch([s for _, s in syms])
    out = [{"rva": r, "mangled": s, "demangled": d} for (r, s), d in zip(syms, dem)]
    json.dump(out, sys.stdout, ensure_ascii=False, indent=0)

def cmd_index(a):
    groups = build_index(a.map)
    n = sum(len(v) for v in groups.values())
    if a.stdout:
        json.dump(groups, sys.stdout, ensure_ascii=False, indent=1)
    else:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(groups, f, ensure_ascii=False, indent=1)
        print(f"index: {len(groups)} 类 / {n} 符号 -> {a.out}", file=sys.stderr)

def cmd_api(a):
    idx = load_idx(a.idx)
    rows = []
    for e, s in class_rows(idx, a.cls):
        rows.append({"rva": e["rva"], "mangled": e["mangled"], "demangled": e["demangled"],
                     "access": s[0], "ret": s[1], "method": s[3], "params": s[4]})
    rows = rows[:a.max]
    if a.json:
        print(json.dumps(rows, ensure_ascii=False, indent=0))
    else:
        for r in rows:
            print(f'{r["ret"] or "void"} {r["method"]}{r["params"]}   // RVA 0x{r["rva"]:06X}')

def cmd_coverage(a):
    idx = load_idx(a.idx)
    rows = [e for e, _s in class_rows(idx, a.cls)]
    hit = miss = 0
    lines = []
    for e in rows:
        r = resolve_rva(e["mangled"])
        if r is not None:
            hit += 1
            lines.append(f"OK   map=0x{e['rva']:06X}  symdb=0x{r:06X}  {e['demangled'][:110]}")
        else:
            miss += 1
            lines.append(f"MISS map=0x{e['rva']:06X}                 {e['demangled'][:110]}")
    if a.all:
        print("\n".join(lines))
    print(f"\n{a.cls}: {len(rows)} 个方法，symdb 命中 {hit}，缺失 {miss} "
          f"（{100.0*hit/max(1,len(rows)):.0f}%）", file=sys.stderr)

def cmd_gap(a):
    idx = load_idx(a.idx)
    bound_syms = set()
    for h in glob.glob(os.path.join(SDK_INCLUDE, "Civ6SDK/**/*.h"), recursive=True):
        src = open(h, encoding="utf-8").read()
        for m in re.finditer(r'"(\?[^"]{10,})"', src):
            bound_syms.add(m.group(1))
    cand = collections.defaultdict(list)
    seen = set()
    for _k, v in idx.items():
        for e in v:
            s = split_sig(e["demangled"])
            if not s:
                continue
            o = s[2]
            if not (o.startswith("GameCore::") or o.startswith("GameEffects::")):
                continue
            if (o, s[3], s[4]) in seen:
                continue
            seen.add((o, s[3], s[4])); cand[o].append((e, s))
    gaps = []
    for o, rows in cand.items():
        if len(rows) < 8:
            continue
        if any(e["mangled"] in bound_syms for e, _ in rows):
            continue
        gaps.append((o, rows))
    gaps.sort(key=lambda x: -len(x[1]))
    print("未绑定的类（方法数>=8）:", len(gaps))
    print()
    for o, rows in gaps[:a.top]:
        res = resolve_batch([e["mangled"] for e, _ in rows])
        ok = sum(1 for e, _ in rows if res.get(e["mangled"]))
        if len(rows) >= 8 and ok / len(rows) >= a.min_cov:
            print("%-56s %3d/%3d  %.0f%%" % (o[:56], ok, len(rows), 100*ok/len(rows)))

def cmd_bind(a):
    idx = load_idx(a.idx)
    rows = class_rows(idx, a.cls)
    verified, skipped = [], []
    for e, s in rows:
        r = resolve_rva(e["mangled"])
        if r is None:
            skipped.append((e, s)); continue
        verified.append((e, s, r))
    print(f"// {a.cls}: {len(rows)} 个方法，symdb 命中 {len(verified)}，"
          f"跳过 {len(skipped)}", file=sys.stderr)
    json.dump({"cls": a.cls, "verified": [[e, s, r] for e, s, r in verified],
               "skipped": [[e, s] for e, s in skipped]},
              open(a.out + ".json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)

def cmd_header(a):
    idx = load_idx(a.idx)
    hits = []
    for k, v in idx.items():
        if a.cls in k:
            hits.extend(v)
    hits.sort(key=lambda x: x["rva"])
    for h in hits[:a.limit]:
        print(f'// RVA 0x{h["rva"]:06X}')
        print(f'// {clean(h["demangled"])}')
        print(f'// {h["mangled"]}')
        print()


def main():
    ap = argparse.ArgumentParser(description="Civ6 SDK 绑定生成工具链（整合版）",
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--map", default=MAP, help="GameCore .map 路径（默认旧版编译器产物）")
    common.add_argument("--idx", default=IDX, help="idx.json 路径（默认 %TEMP%/idx.json）")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("symbols", parents=[common], help="解析 map -> 符号列表")
    p.add_argument("filter", nargs="?", default=None)
    p.set_defaults(func=cmd_symbols)

    p = sub.add_parser("index", parents=[common], help="按类归组 -> idx.json")
    p.add_argument("--out", default=IDX)
    p.add_argument("--stdout", action="store_true", help="打印到 stdout 而非写文件")
    p.set_defaults(func=cmd_index)

    p = sub.add_parser("api", parents=[common], help="某类成员函数表")
    p.add_argument("--class", dest="cls", required=True)
    p.add_argument("--max", type=int, default=400)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_api)

    p = sub.add_parser("coverage", parents=[common], help="某类 symdb 覆盖率")
    p.add_argument("--class", dest="cls", required=True)
    p.add_argument("--all", action="store_true")
    p.set_defaults(func=cmd_coverage)

    p = sub.add_parser("gap", parents=[common], help="未绑定但值得做的类")
    p.add_argument("--top", type=int, default=40)
    p.add_argument("--min-cov", dest="min_cov", type=float, default=0.6)
    p.set_defaults(func=cmd_gap)

    p = sub.add_parser("bind", parents=[common], help="生成绑定数据 + .json 侧车")
    p.add_argument("--class", dest="cls", required=True)
    p.add_argument("--ns", default=None)
    p.add_argument("--out", required=True)
    p.add_argument("--title", default=None)
    p.set_defaults(func=cmd_bind)

    p = sub.add_parser("header", parents=[common], help="可读 C++ 头片段")
    p.add_argument("--class", dest="cls", required=True)
    p.add_argument("--limit", type=int, default=200)
    p.set_defaults(func=cmd_header)

    a = ap.parse_args()
    a.func(a)

if __name__ == "__main__":
    main()
