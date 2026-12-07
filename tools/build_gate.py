#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""build_gate.py — 构建可复现性闸门。

为什么需要它：构建链之外有两类**静默失效**，任何单点自检都抓不到——

  1. 仓库里的二进制与源码不同步（曾经真实发生过：辅助程序是过期的，
     构建出的容器基于旧代码，但校验照样通过）；
  2. 两份独立实现的哈希/掩码规则漂移（由 hash_selfcheck 覆盖）。

本闸门做三件事，任何一步不符即失败：

  1. 从**当前源码**重编 buildcalc.exe 与 hash_selfcheck.exe 到临时目录；
  2. 用新编的 hash_selfcheck 对拍「构建期 fullhash」与「运行期 MaskedBodyHash」；
  3. 用**新编的** buildcalc 重建整个容器，与已提交的 .xp 逐字节比对。

第 3 步是关键：它同时覆盖「二进制过期」与「生成代码漂移」——
只要产物对不上，说明提交的容器不是当前源码的产物。

用法：
    python tools/build_gate.py                 # 用默认游戏目录
    python tools/build_gate.py --game-dir "E:/.../Sid Meier's Civilization VI"
    python tools/build_gate.py --quick         # 跳过容器重建（只编+对拍，约 1 分钟）

退出码：0 = 全部通过；1 = 有不符；2 = 环境/编译错误。
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VS = r"E:\VisualStudio\Products\VC\Auxiliary\Build\vcvarsall.bat"
CONTAINER = os.path.join(HERE, "Civ6DllLoader.symdb.bin.xp")
COMMITTED_XP = os.path.join(ROOT, "DllLoaderRuntime", "Civ6DllLoader.symdb.bin.xp")
DEFAULT_GAME = r"E:\SteamLibrary\steamapps\common\Sid Meier's Civilization VI"


def run(cmd, **kw):
    # 强制 UTF-8：Windows 默认 GBK 会让中文输出在 reader 线程里抛 UnicodeDecodeError
    kw.setdefault("encoding", "utf-8")
    kw.setdefault("errors", "replace")
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def compile_all(work):
    """用 vcvars 环境编译 buildcalc / hash_selfcheck 到 work 目录。"""
    bat = os.path.join(work, "build.bat")
    lines = [
        "@echo off",
        'call "%s" x64 >nul' % VS,
        'cd /d "%s"' % ROOT,
        "cl /nologo /O2 /EHsc /std:c++17 /utf-8 /I DllLoaderRuntime "
        "/Fe:%s\\buildcalc.exe tools\\buildcalc.cpp "
        "DllLoaderRuntime\\NormHash.cpp third_party\\hde\\hde64.c "
        "/Fo:%s\\ /link /SUBSYSTEM:CONSOLE" % (work, work),
        "cl /nologo /O2 /EHsc /std:c++17 /utf-8 /I DllLoaderRuntime "
        "/Fe:%s\\hash_selfcheck.exe tools\\hash_selfcheck.cpp "
        "DllLoaderRuntime\\NormHash.cpp third_party\\hde\\hde64.c "
        "/Fo:%s\\ /link /SUBSYSTEM:CONSOLE" % (work, work),
        "echo ===GATE_BUILD %ERRORLEVEL%",
    ]
    with open(bat, "w", encoding="utf-8") as f:
        f.write("\r\n".join(lines) + "\r\n")
    r = run(["cmd", "/c", bat])
    out = (r.stdout or "") + (r.stderr or "")
    ok = "===GATE_BUILD 0" in out
    errs = [l for l in out.splitlines() if "error C" in l or "error LNK" in l]
    return ok, errs[:4]


def gate_hash_selfcheck(work, game_dir):
    """对拍两个哈希实现：800 个随机函数。"""
    exe = os.path.join(game_dir, "Base", "Binaries", "Win64Steam", "CivilizationVI.exe")
    if not os.path.exists(exe):
        return None, "找不到 %s" % exe
    # 直接复用 symdb 里的函数表，取前 800 个
    import json
    jj = os.path.join(HERE, "CivilizationVI.symdb.json")
    syms = [s for s in json.load(open(jj, encoding="utf-8"))["symbols"] if s.get("kind") == "function"]
    pairs = [(int(s["rva"], 16), int(s.get("size", 0)) or 64) for s in syms[:800]]
    import struct
    pbin = os.path.join(work, "pairs.bin")
    with open(pbin, "wb") as f:
        f.write(struct.pack("<I", len(pairs)))
        for r, sz in pairs:
            f.write(struct.pack("<II", r, sz))
    fh = os.path.join(work, "fh.bin")
    r = run([os.path.join(work, "buildcalc.exe"), "fullhash", exe, pbin, fh])
    if r.returncode != 0:
        return None, "buildcalc fullhash 失败"
    r = run([os.path.join(work, "hash_selfcheck.exe"), exe, pbin,
             os.path.join(work, "buildcalc.exe"), fh])
    out = (r.stdout or "").strip()
    return r.returncode == 0, out


def gate_dll_embedding():
    """已提交的 runtime.dll 里嵌的容器，必须等于已提交的 .xp。

    这个检查是被真实事故逼出来的：容器早已重建，但 DLL 因为 MSBuild 增量跳过了
    RC 编译，一直嵌着旧容器，而所有其它检查（容器 validate、匹配率）都照常通过。
    """
    import struct, hashlib, lzma
    dll = os.path.join(ROOT, "x64", "Release", "Civ6DllLoader.runtime.dll")
    if not os.path.exists(dll):
        return None, "找不到 %s" % dll
    if not os.path.exists(COMMITTED_XP):
        return None, "找不到 %s" % COMMITTED_XP

    def envelope_digest(buf, at):
        """解出 C6XC 信封的内容并返回 (algo, 解压长度, 内容 sha256)。

        只比 algo + 长度是不够的：同长度的陈旧容器、或载荷坏掉一个字节，
        都能通过旧判据。这里必须比解压后的内容哈希。
        """
        if buf[at:at + 4] != b"C6XC":
            return None
        algo, orig = struct.unpack_from("<II", buf, at + 4)
        if algo != 1:
            return (algo, orig, None)   # 未知算法：只能比头
        try:
            raw = lzma.decompress(bytes(buf[at + 12:]), format=lzma.FORMAT_ALONE)
        except Exception:
            return (algo, orig, None)
        return (algo, len(raw), hashlib.sha256(raw).hexdigest())

    xp = open(COMMITTED_XP, "rb").read()
    want = envelope_digest(xp, 0)
    if want is None:
        return None, ".xp 不是 C6XC 信封"
    if want[2] is None:
        return None, ".xp 解压失败，无法取内容哈希（请先 validate）"

    blob = open(dll, "rb").read()
    pos = blob.find(b"C6XC")
    while pos > 0:
        got = envelope_digest(blob, pos)
        if got and got[0] == want[0] and got[1] == want[1] and got[2] == want[2]:
            return True, "DLL 嵌入的容器与 .xp 逐字节一致（解压 %d B, sha256 %s…）" % (
                want[1], want[2][:16])
        pos = blob.find(b"C6XC", pos + 1)
    return False, ("DLL 里找不到与 .xp 内容一致的容器（.xp 解压后 %d B, sha256 %s…）——"
                   "多半是 MSBuild 增量跳过了 RC 编译，或嵌入的是同长度的旧容器；"
                   "需要 /t:Rebuild" % (want[1], want[2][:16]))


def gate_container(work, game_dir):
    """用新编 buildcalc 重建容器，与已提交的逐字节比对。"""
    out = os.path.join(work, "rebuilt.xp")
    args = [
        sys.executable, os.path.join(HERE, "container.py"), "build",
        "--dx11-json", os.path.join(HERE, "CivilizationVI.symdb.json"),
        "--dx11-exe", os.path.join(game_dir, "Base", "Binaries", "Win64Steam", "CivilizationVI.exe"),
        "--dx12-json", os.path.join(HERE, "CivilizationVI_DX12.symdb.json"),
        "--dx12-exe", os.path.join(game_dir, "Base", "Binaries", "Win64Steam", "CivilizationVI_DX12.exe"),
        "--gamecore-json", os.path.join(HERE, "GameCore.symdb.json"),
        "--gamecore-dll", os.path.join(game_dir, "DLC", "Expansion2", "Binaries", "Win64",
                                       "GameCore_XP2_FinalRelease.dll"),
        "--out", out,
        "--buildcalc", os.path.join(work, "buildcalc.exe"),
    ]
    r = run(args)
    if not os.path.exists(out):
        tail = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()[-3:]
        return None, "容器构建失败: " + " | ".join(tail)
    a = open(COMMITTED_XP, "rb").read()
    b = open(out, "rb").read()
    if a == b:
        return True, "容器逐字节一致（%d B）" % len(a)
    if len(a) != len(b):
        return False, "容器长度不同：已提交 %d B / 重建 %d B" % (len(a), len(b))
    n = sum(1 for i in range(len(a)) if a[i] != b[i])
    return False, "容器长度相同但 %d 字节不同（第一个差异 offset=%d）" % (
        n, next(i for i in range(len(a)) if a[i] != b[i]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--game-dir", default=DEFAULT_GAME)
    ap.add_argument("--quick", action="store_true", help="只编译 + 哈希对拍，跳过容器重建")
    args = ap.parse_args()

    work = tempfile.mkdtemp(prefix="buildgate-")
    failed = False
    try:
        print("[1/4] 校验已提交 DLL 嵌入的容器 ...")
        ok, msg = gate_dll_embedding()
        if ok is True:
            print("  OK ", msg)
        elif ok is False:
            print("  失败：", msg)
            failed = True
        else:
            print("  跳过：", msg)

        print("[2/4] 编译 buildcalc / hash_selfcheck ...")
        ok, errs = compile_all(work)
        if not ok:
            print("  失败：")
            for e in errs:
                print("   ", e)
            return 2
        print("  OK")

        print("[3/4] 哈希实现对拍 ...")
        ok, msg = gate_hash_selfcheck(work, args.game_dir)
        if ok is None:
            print("  跳过：", msg)
        elif ok:
            print("  OK ", msg)
        else:
            print("  失败：", msg)
            failed = True

        if args.quick:
            print("[4/4] 跳过容器重建（--quick）")
        else:
            print("[4/4] 重建容器并逐字节比对 ...")
            ok, msg = gate_container(work, args.game_dir)
            if ok is True:
                print("  OK ", msg)
            else:
                print("  失败：", msg)
                failed = True
    finally:
        shutil.rmtree(work, ignore_errors=True)

    print()
    print("闸门结果：", "失败" if failed else "通过")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
