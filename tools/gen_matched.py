# -*- coding: utf-8 -*-
"""把 buildcalc match --dump 的 TSV 转成 rva_to_symbol 内嵌的'已匹配新 RVA'集合。"""
import argparse, os, struct, sys, zlib

HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, 'rva_to_symbol', 'data')
TMP = os.path.join(os.path.dirname(HERE), '_tmp')
IMAGES = [
    ('dx11',     'map_dx11.tsv', 'matched.dx11.z'),
    ('dx12',     'map_dx12.tsv', 'matched.dx12.z'),
    ('gamecore', 'map_gc.tsv',   'matched.gamecore.z'),
]

def load(path):
    out = set()
    with open(path, encoding='utf-8') as f:
        for line in f:
            if line.startswith('#') or not line.strip():
                continue
            parts = line.split(chr(9))
            if len(parts) < 3:
                continue
            out.add(int(parts[2], 16))
    return sorted(out)

def main():
    ap = argparse.ArgumentParser(description='生成已匹配 RVA 集合（rva_to_symbol 内嵌）')
    ap.add_argument('--check', action='store_true')
    args = ap.parse_args()
    rc = 0
    for flag, tsv, out_name in IMAGES:
        src = os.path.join(TMP, tsv)
        dst = os.path.join(DATA_DIR, out_name)
        if not os.path.isfile(src):
            print('[%s] 缺少 %s（先跑 buildcalc match --dump）' % (flag, src))
            rc = 1
            continue
        rvas = load(src)
        raw = b''.join(struct.pack('<I', v) for v in rvas)
        packed = zlib.compress(raw, 9)
        if args.check:
            cur = open(dst, 'rb').read() if os.path.isfile(dst) else b''
            if cur != packed:
                print('[%s] 产物已过期：%s' % (flag, out_name))
                rc = 1
            else:
                print('[%s] OK  %d 条，%.2f MB' % (flag, len(rvas), len(packed) / 1048576.0))
            continue
        os.makedirs(DATA_DIR, exist_ok=True)
        with open(dst, 'wb') as f:
            f.write(packed)
        print('[%s] %d 条 -> %.2f MB %s' % (flag, len(rvas), len(packed) / 1048576.0, out_name))
    return rc

if __name__ == '__main__':
    sys.exit(main())