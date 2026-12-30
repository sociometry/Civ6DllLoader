#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rva_to_symbol.py - query symbol info for an RVA of a Civ6 image (pure Python 3 stdlib)."""

from __future__ import annotations

import bisect
import json
import os
import struct
import sys
import zlib
from collections import defaultdict
from dataclasses import dataclass

VERSION = "0.3.0"
HERE = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(HERE, "data")


@dataclass(frozen=True)
class Image:
    selector: str
    image_id: int
    label: str
    source: str
    matched_file: str


IMAGES: tuple[Image, ...] = (
    Image("gamecore", 5, "GameCoreXP2", "GameCore.symdb.json", "matched.gamecore.z"),
    Image("dx11", 1, "ExeDx11", "CivilizationVI.symdb.json", "matched.dx11.z"),
    Image("dx12", 2, "ExeDx12", "CivilizationVI_DX12.symdb.json", "matched.dx12.z"),
)

USAGE = """\
rva_to_symbol - query symbol info for an RVA of a Civ6 image

USAGE:
    rva_to_symbol.py <IMAGE> [FLAGS] <RVA>...
    rva_to_symbol.py <IMAGE> [FLAGS] {<RVA>,<RVA>...}...
    rva_to_symbol.py <IMAGE> [FLAGS] rva <RVA>...
    rva_to_symbol.py <IMAGE> [FLAGS] symbol <NAME>...
    rva_to_symbol.py <IMAGE> [FLAGS] string <TEXT>...
    rva_to_symbol.py <IMAGE> check <RVA>:<NAME>...
    rva_to_symbol.py -h | --help
    rva_to_symbol.py --version
    rva_to_symbol.py --list

QUERY MODES:
    rva      (default)  RVA -> symbol info.
    symbol              symbol name -> RVA. Also accepted as "name".
                        Exact match first; if that misses, falls back to a
                        signature-stripped match ("Foo::Bar(int)" -> "Foo::Bar").
                        One hit prints the full record; several hits print
                        "  <rva>  <name>" per line for you to pick from.
    string              substring search (case-sensitive) over every function's
                        referenced strings; prints "  <rva>  <demangled>  [str]"
                        per hit. Also accepted as "strstr".
    check               <RVA>:<NAME> pairs -> verify they correspond.
                        Also accepted as "verify".

IMAGE (exactly one is required):
    -gamecore        GameCore_XP2_FinalRelease.dll (image 5)
    -dx11            CivilizationVI.exe           (image 1)
    -dx12            CivilizationVI_DX12.exe      (image 2)
                     Also accepted as --gamecore etc.

FLAGS:
    --kind           Output only the kind field.
    --demangled      Output only the demangled field.
    --mangled        Output only the mangled field.
    --vtable_xrefs   Output only the vtable_xrefs field.
    --strings        Output only the strings field (referenced strings).
    -h, --help       Print this help to stdout and exit 0.
    --version        Print "rva_to_symbol <version>" to stdout and exit 0.
    --list           List available images and exit 0.

EXIT CODES:
    0    every target was found
    1    at least one target was not found (found targets still print)
    2    usage/argument error, or the symbol table could not be loaded
"""

MATCH_HINT = (
    "  NOTE: this RVA is not in the old -> current match table; \n"
    "  the function may fail to resolve after a game update.\n"
    "  This is derived from matching data between two specific builds, not a general claim."
)


def hex_upper(rva: int) -> str:
    return f"0x{rva:X}"


def hex_lower(rva: int) -> str:
    return f"0x{rva:x}"


def normalize_rva(tok: str) -> str:
    if tok.startswith(("0x", "0X")):
        rest = tok[2:]
    else:
        rest = tok
    if not rest or not all(c in "0123456789abcdefABCDEF" for c in rest):
        raise ValueError(f"error: invalid RVA: {tok}")
    return f"0x{rest.lower()}"


def parse_key(key: str) -> int | None:
    try:
        return int(key[2:] if key.startswith("0x") else key, 16)
    except ValueError:
        return None


def fmt_list(xs: list[str]) -> str:
    return "[]" if not xs else "[" + ", ".join(xs) + "]"


def strip_signature(name: str) -> str:
    idx = name.find("(")
    return name if idx == -1 else name[:idx]


def load_image(image: Image) -> dict[str, dict]:
    src = os.path.join(HERE, image.source)
    try:
        with open(src, "r", encoding="utf-8") as f:
            data = json.load(f)
    except OSError as exc:
        print(f"error: cannot open symbol table for {image.selector} ({src}): {exc}", file=sys.stderr)
        sys.exit(2)
    except json.JSONDecodeError as exc:
        print(f"error: cannot parse symbol table for {image.selector} ({src}): {exc}", file=sys.stderr)
        sys.exit(2)

    str_table: list[str] = data.get("strings", [])
    rva_map: dict[str, dict] = {}
    xrefs_raw: dict[str, list[tuple[int, int]]] = defaultdict(list)

    for sym in data["symbols"]:
        rva = int(sym["rva"], 16)
        key = hex_lower(rva)
        refs = sym.get("strRefs")
        rva_map[key] = {
            "kind": sym["kind"],
            "demangled": sym.get("demangled", ""),
            "mangled": sym.get("mangled", ""),
            "vtable_xrefs": [],
            "strings": [str_table[i] for i in refs] if refs else [],
        }

    for sym in data["symbols"]:
        if sym["kind"] != "vtable":
            continue
        vt_rva = int(sym["rva"], 16)
        for slot in sym.get("slots", []):
            off = int(slot["offset"])
            fn_key = hex_lower(int(slot["funcRva"], 16))
            if fn_key in rva_map:
                xrefs_raw[fn_key].append((vt_rva, off))

    for fn_key, pairs in xrefs_raw.items():
        rva_map[fn_key]["vtable_xrefs"] = [
            f"{hex_upper(vt)}:{hex_upper(off)}" for vt, off in sorted(set(pairs))
        ]

    return rva_map


def load_matched_set(image: Image) -> list[int]:
    path = os.path.join(DATA_DIR, image.matched_file)
    if not os.path.isfile(path):
        return []
    try:
        raw = zlib.decompress(open(path, "rb").read())
    except (OSError, zlib.error):
        return []
    count = len(raw) // 4
    return list(struct.unpack(f"<{count}I", raw[: count * 4]))


class NameIndex:
    def __init__(self, rva_map: dict[str, dict]) -> None:
        by_name: dict[str, set[int]] = defaultdict(set)
        for key, entry in rva_map.items():
            rva = parse_key(key)
            if rva is None:
                continue
            for name in (entry["demangled"], entry["mangled"]):
                if name:
                    by_name[name].add(rva)
        self.by_name: dict[str, list[int]] = {k: sorted(v) for k, v in by_name.items()}

    def lookup(self, query: str) -> list[tuple[str, int]]:
        exact = self.by_name.get(query)
        if exact is not None:
            return [(query, r) for r in exact]
        bare = strip_signature(query)
        hits: list[tuple[str, int]] = []
        for name, rvas in self.by_name.items():
            if strip_signature(name) == bare:
                for r in rvas:
                    hits.append((name, r))
        hits.sort(key=lambda pair: pair[1])
        deduped: list[tuple[str, int]] = []
        seen: set[int] = set()
        for name, r in hits:
            if r not in seen:
                seen.add(r)
                deduped.append((name, r))
        return deduped


def run_symbol(
    rva_map: dict[str, dict],
    queries: list[str],
    f_kind: bool,
    f_demangled: bool,
) -> int:
    idx = NameIndex(rva_map)
    miss = False
    for q in queries:
        hits = idx.lookup(q)
        if not hits:
            print(f"{q}: not found")
            miss = True
            continue
        if len(hits) == 1:
            name, rva = hits[0]
            key = hex_lower(rva)
            print(name)
            print(f"  {'rva:':<15}0x{rva:X}")
            entry = rva_map.get(key)
            if entry is not None:
                if f_kind or (not f_kind and not f_demangled):
                    print(f"  {'kind:':<15}{entry['kind']}")
                if f_demangled or (not f_kind and not f_demangled):
                    print(f"  {'demangled:':<15}{entry['demangled']}")
                    print(f"  {'mangled:':<15}{entry['mangled']}")
                    print(f"  {'vtable_xrefs:':<15}{fmt_list(entry['vtable_xrefs'])}")
                    print(f"  {'strings:':<15}{fmt_list(entry['strings'])}")
        else:
            print(f"{q}: {len(hits)} matches")
            for name, rva in hits:
                note = "" if name == q else "  (fuzzy)"
                print(f"  0x{rva:X}  {name}{note}")
    return 1 if miss else 0


def run_string(rva_map: dict[str, dict], queries: list[str]) -> int:
    miss = False
    for q in queries:
        hits: list[tuple[int, dict, str]] = []
        for key, entry in rva_map.items():
            rva = parse_key(key)
            if rva is None:
                continue
            for s in entry["strings"]:
                if q in s:
                    hits.append((rva, entry, s))
                    break
        if not hits:
            print(f"{q}: not found")
            miss = True
            continue
        hits.sort(key=lambda item: item[0])
        print(f"{q}: {len(hits)} matches")
        for rva, entry, s in hits:
            print(f"  0x{rva:X}  {entry['demangled']}  [{s}]")
    return 1 if miss else 0


def run_check(rva_map: dict[str, dict], queries: list[str]) -> int:
    idx = NameIndex(rva_map)
    bad = False
    for q in queries:
        if ":" not in q:
            print(f"error: malformed check item: {q} (expected RVA:symbol)", file=sys.stderr)
            return 2
        a, b = q.split(":", 1)
        a_s = a.strip()
        if not (a_s.startswith(("0x", "0X")) or (a_s and all(c in "0123456789abcdefABCDEF" for c in a_s))):
            print(f"error: malformed check item: {q} (expected RVA:symbol)", file=sys.stderr)
            return 2
        try:
            key = normalize_rva(a_s)
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 2
        name = b.strip()
        rva = parse_key(key) or 0
        entry = rva_map.get(key)
        name_hits = idx.lookup(name)
        name_ok = any(r == rva for _, r in name_hits)
        if entry is not None and name_ok:
            print(f"OK  0x{rva:X}  {entry['demangled']}")
        elif entry is not None:
            bad = True
            print(f"!!   0x{rva:X}  {entry['demangled']}")
            if not name_hits:
                print(f"      符号名查不到：{name}")
            else:
                actual = ", ".join(f"0x{r:X}" for _, r in name_hits)
                print(f"      符号 {name} 实际在：{actual}")
        else:
            bad = True
            print(f"!!   0x{rva:X}  该 RVA 在符号表里不存在")
            if name_hits:
                actual = ", ".join(f"0x{r:X}" for _, r in name_hits)
                print(f"      符号 {name} 实际在：{actual}")
    return 1 if bad else 0


def main(argv: list[str]) -> int:
    positionals: list[str] = []
    f_kind = False
    f_demangled = False
    f_mangled = False
    f_xrefs = False
    f_strings = False
    images: list[Image] = []
    mode: str | None = None

    by_selector = {img.selector: img for img in IMAGES}

    for a in argv:
        if a.startswith("-"):
            if a == "--kind":
                f_kind = True
                continue
            if a == "--demangled":
                f_demangled = True
                continue
            if a == "--mangled":
                f_mangled = True
                continue
            if a == "--vtable_xrefs":
                f_xrefs = True
                continue
            if a == "--strings":
                f_strings = True
                continue
            if a in ("-h", "--help"):
                sys.stdout.write(USAGE)
                return 0
            if a == "--version":
                print(f"rva_to_symbol {VERSION}")
                return 0
            if a == "--list":
                for img in IMAGES:
                    print(f"-{img.selector:<9} image={img.image_id}  {img.label:<14} {img.source}")
                return 0

            bare = a.lstrip("-").lower()
            img = by_selector.get(bare)
            if img is not None:
                images.append(img)
            else:
                print(f"error: unknown flag: {a}", file=sys.stderr)
                print("hint: image must be one of -gamecore, -dx11, -dx12", file=sys.stderr)
                return 2
        else:
            positionals.append(a)

    if positionals:
        first = positionals[0]
        if first in ("symbol", "name"):
            mode = "symbol"
            positionals.pop(0)
        elif first in ("check", "verify"):
            mode = "check"
            positionals.pop(0)
        elif first in ("string", "strstr"):
            mode = "string"
            positionals.pop(0)

    if not images:
        print("error: no image specified", file=sys.stderr)
        print("hint: pass exactly one of -gamecore, -dx11, -dx12", file=sys.stderr)
        return 2
    if len(images) > 1:
        print("error: more than one image specified", file=sys.stderr)
        print("hint: pass exactly one of -gamecore, -dx11, -dx12", file=sys.stderr)
        return 2
    image = images[0]

    if positionals and positionals[0] == "rva":
        positionals.pop(0)

    if not positionals:
        sys.stderr.write(USAGE)
        return 2

    queries: list[str] = []
    for t in positionals:
        if t.startswith("{"):
            if not t.endswith("}"):
                print(f"error: malformed group: {t}", file=sys.stderr)
                return 2
            inner = t[1:-1]
            if not inner:
                print(f"error: empty group: {t}", file=sys.stderr)
                return 2
            for part in inner.split(","):
                p = part.strip()
                if not p:
                    print(f"error: empty element in group: {t}", file=sys.stderr)
                    return 2
                queries.append(p)
        else:
            queries.append(t)

    if mode is not None:
        rva_map = load_image(image)
        if mode == "symbol":
            return run_symbol(rva_map, queries, f_kind, f_demangled)
        if mode == "check":
            return run_check(rva_map, queries)
        if mode == "string":
            return run_string(rva_map, queries)

    norm: list[str] = []
    for q in queries:
        try:
            norm.append(normalize_rva(q))
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 2

    rva_map = load_image(image)
    matched = load_matched_set(image)
    any_selector = f_kind or f_demangled or f_mangled or f_xrefs or f_strings
    miss = False

    for rva in norm:
        entry = rva_map.get(rva)
        if entry is None:
            print(f"{rva}: not found")
            miss = True
            continue
        print(rva)
        val = parse_key(rva)
        if val is not None:
            pos = bisect.bisect_left(matched, val)
            if pos >= len(matched) or matched[pos] != val:
                print(MATCH_HINT)
        if not any_selector or f_kind:
            print(f"  {'kind:':<15}{entry['kind']}")
        if not any_selector or f_demangled:
            print(f"  {'demangled:':<15}{entry['demangled']}")
        if not any_selector or f_mangled:
            print(f"  {'mangled:':<15}{entry['mangled']}")
        if not any_selector or f_xrefs:
            print(f"  {'vtable_xrefs:':<15}{fmt_list(entry['vtable_xrefs'])}")
        if not any_selector or f_strings:
            print(f"  {'strings:':<15}{fmt_list(entry['strings'])}")

    return 1 if miss else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
