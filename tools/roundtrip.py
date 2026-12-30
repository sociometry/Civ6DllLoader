# -*- coding: utf-8 -*-
"""tools/roundtrip.py — 往返一致性测试：用新素材建反向容器，从新映像匹配回旧映像，
再和正向映射比对。

判据（不依赖符号名，两条证据链独立）：
    正向 X→Y，反向 Y→Z
        Z == X  → 互证
        Z != X  → 矛盾（至少一边错）
        反向无  → 单向（不构成反证）

用法：
    python tools/roundtrip.py --forward _tmp/map_gc.tsv --module gamecore
    python tools/roundtrip.py --forward _tmp/map_gc.tsv --module gamecore --refresh
"""
import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def default_buildcalc():
    env_p = os.environ.get("CIV6_BUILDCALC")
    if env_p and os.path.isfile(env_p):
        return env_p
    parent = os.path.dirname(ROOT)
    for d in (
        os.path.join(ROOT, "build", "tools"),
        os.path.join(parent, "build", "Civ6DllLoader-tools", "tools"),
        HERE,
    ):
        cand = os.path.join(d, "buildcalc")
        if os.path.isfile(cand):
            return cand
    return shutil.which("buildcalc") or os.path.join(parent, "build", "Civ6DllLoader-tools", "tools", "buildcalc")

STEAM = r"E:\SteamLibrary\steamapps\common\Sid Meier's Civilization VI"
MODULES = {
    "dx11": {
        "id": 1,
        "new_pe": os.path.join(STEAM, "Base", "Binaries", "Win64Steam", "CivilizationVI.exe"),
        "old_pe": os.path.join(ROOT, "tools", "materials_old", "images", "CivilizationVI_old.exe"),
        "new_json": os.path.join(ROOT, "tools", "CivilizationVI.symdb.json"),
        "old_json": os.path.join(ROOT, "tools", "materials_old", "CivilizationVI_old.symdb.json"),
    },
    "dx12": {
        "id": 2,
        "new_pe": os.path.join(STEAM, "Base", "Binaries", "Win64Steam", "CivilizationVI_DX12.exe"),
        "old_pe": os.path.join(ROOT, "tools", "materials_old", "images", "CivilizationVI_DX12_old.exe"),
        "new_json": os.path.join(ROOT, "tools", "CivilizationVI_DX12.symdb.json"),
        "old_json": os.path.join(ROOT, "tools", "materials_old", "CivilizationVI_DX12_old.symdb.json"),
    },
    "gamecore": {
        "id": 5,
        "new_pe": os.path.join(STEAM, "DLC", "Expansion2", "Binaries", "Win64",
                               "GameCore_XP2_FinalRelease.dll"),
        "old_pe": os.path.join(ROOT, "tools", "materials_old", "images", "GameCore_old.dll"),
        "new_json": os.path.join(ROOT, "tools", "GameCore.symdb.json"),
        "old_json": os.path.join(ROOT, "tools", "materials_old", "GameCore_old.symdb.json"),
    },
}


def load_map(path):
    """读 --dump 产物：4 列是 pdata 映射（带 conf），3 列是 leafMap。"""
    pd, lf = {}, {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("#"):
                continue
            q = line.rstrip("\n").split("\t")
            if len(q) >= 4 and q[3].isdigit():
                pd[int(q[1], 16)] = (int(q[2], 16), int(q[3]))
            elif len(q) == 3 and q[1].startswith("0x"):
                lf[int(q[1], 16)] = int(q[2], 16)
    return pd, lf


def build_reverse_container(mod, out_xp, buildcalc, refresh):
    if os.path.exists(out_xp) and not refresh:
        print("  反向容器已存在，复用：%s" % out_xp)
        return
    print("  构建反向容器（新素材）：%s" % out_xp)
    args = [
        sys.executable, os.path.join(ROOT, "tools", "container.py"), "build",
        "--dx11-json", MODULES["dx11"]["new_json"], "--dx11-exe", MODULES["dx11"]["new_pe"],
        "--dx12-json", MODULES["dx12"]["new_json"], "--dx12-exe", MODULES["dx12"]["new_pe"],
        "--gamecore-json", MODULES["gamecore"]["new_json"],
        "--gamecore-dll", MODULES["gamecore"]["new_pe"],
        "--out", out_xp, "--buildcalc", buildcalc,
    ]
    r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        raise RuntimeError("container build failed: %s" % (r.stderr or r.stdout)[-400:])


def run_reverse_match(mod, rev_xp, matcher, out_tsv):
    print("  反向匹配：新映像 -> 旧映像")
    args = [matcher, "match", mod["new_pe"], mod["old_pe"], rev_xp, str(mod["id"]),
            "--dump", out_tsv]
    r = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if r.returncode != 0:
        raise RuntimeError("reverse match failed: %s" % (r.stderr or r.stdout)[-400:])
    for line in (r.stdout or "").splitlines():
        if "pdata matched" in line or "flat map" in line:
            print("    " + line.strip())


def main():
    ap = argparse.ArgumentParser(description="往返一致性测试")
    ap.add_argument("--forward", required=True, help="正向 --dump 产物（旧->新）")
    ap.add_argument("--module", default="gamecore", choices=list(MODULES), help="模块")
    ap.add_argument("--buildcalc", default=default_buildcalc(),
                    help="容器构建 helper")
    ap.add_argument("--matcher", default=default_buildcalc(),
                    help="匹配器（matchmode 编出来的）")
    ap.add_argument("--rev-container", default=None, help="反向容器路径（默认 _tmp/roundtrip_<模块>.xp）")
    ap.add_argument("--refresh", action="store_true", help="强制重建反向容器")
    ap.add_argument("--keep", action="store_true", help="保留中间文件")
    a = ap.parse_args()

    mod = MODULES[a.module]
    for k in ("new_pe", "old_pe", "new_json"):
        if not os.path.exists(mod[k]):
            print("缺少文件：%s" % mod[k])
            return 2
    tmp = os.path.join(ROOT, "_tmp")
    os.makedirs(tmp, exist_ok=True)
    rev_xp = a.rev_container or os.path.join(tmp, "roundtrip_%s.xp" % a.module)
    rev_tsv = os.path.join(tmp, "roundtrip_%s.tsv" % a.module)

    print("== 模块 %s" % a.module)
    build_reverse_container(mod, rev_xp, a.buildcalc, a.refresh)
    run_reverse_match(mod, rev_xp, a.matcher, rev_tsv)

    fwd_pd, fwd_lf = load_map(a.forward)
    rev_pd, rev_lf = load_map(rev_tsv)
    back = {k: v[0] for k, v in rev_pd.items()}
    back.update(rev_lf)

    stat = {}
    conflicts = []
    def judge(o, n, tier):
        b = back.get(n)
        if b is None:
            stat[(tier, "单向")] = stat.get((tier, "单向"), 0) + 1
        elif b == o:
            stat[(tier, "互证")] = stat.get((tier, "互证"), 0) + 1
        else:
            stat[(tier, "矛盾")] = stat.get((tier, "矛盾"), 0) + 1
            conflicts.append((tier, o, n, b))

    for o, (n, c) in fwd_pd.items():
        judge(o, n, "conf%d" % c)
    for o, n in fwd_lf.items():
        judge(o, n, "叶子")

    print()
    print("== 往返比对（正向 %d 条）" % (len(fwd_pd) + len(fwd_lf)))
    tiers = ["conf1", "conf2", "conf3", "conf0", "叶子"]
    print("    %-8s %8s %8s %8s %8s" % ("档位", "互证", "矛盾", "单向", "矛盾率"))
    for t in tiers:
        ag = stat.get((t, "互证"), 0); cf = stat.get((t, "矛盾"), 0); ms = stat.get((t, "单向"), 0)
        tot = ag + cf + ms
        if tot == 0:
            continue
        print("    %-8s %8d %8d %8d %7.3f%%" % (t, ag, cf, ms, 100.0 * cf / tot))
    tag = sum(stat.get((t, "互证"), 0) for t in tiers)
    tcf = sum(stat.get((t, "矛盾"), 0) for t in tiers)
    tms = sum(stat.get((t, "单向"), 0) for t in tiers)
    ttot = tag + tcf + tms
    print("    %-8s %8d %8d %8d %7.3f%%" % ("合计", tag, tcf, tms, 100.0 * tcf / max(1, ttot)))

    if conflicts:
        print()
        print("== 矛盾清单（前 20 条）")
        for tier, o, n, b in conflicts[:20]:
            print("    %-6s 旧0x%-7X -> 新0x%-7X  反向却 -> 旧0x%X" % (tier, o, n, b))

    if not a.keep:
        for p in (rev_tsv,):
            try:
                os.unlink(p)
            except OSError:
                pass
    return 1 if conflicts else 0


if __name__ == "__main__":
    sys.exit(main())
