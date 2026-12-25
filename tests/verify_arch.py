#!/usr/bin/env python3
"""
Architectural verification suite for Civ6DllLoader (Linux/Proton x64 PE invariants).

Verifies compiled objects and PE binaries directly via llvm-readobj / PE parsing:
  - Step 1: SafeProbe.cpp.obj has real Windows x64 SEH (__C_specific_handler) on every probe.
  (Extended at each step as architectural fixes land.)
"""

from __future__ import annotations
import argparse
import pathlib
import re
import struct
import subprocess
import sys
import tempfile

LOADER_DIR = pathlib.Path(__file__).resolve().parents[1]
ROOT = LOADER_DIR.parent
BUILD_LOADER = ROOT / "build/Civ6DllLoader"
OBJ_DIR = BUILD_LOADER / "CMakeFiles/Civ6DllLoaderRuntime.dir/DllLoaderRuntime"


def read_rcdata105_version(dll_path: pathlib.Path) -> tuple[int, int, int] | None:
    """Parse RCDATA 105 (magic 0x54523643, format 1, major/minor/patch) directly from PE bytes."""
    data = dll_path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\0\0":
        return None
    num_sec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_sz
    rsrc_sec = None
    for i in range(num_sec):
        off = sec_off + i * 40
        name = data[off:off + 8].rstrip(b"\0")
        if name == b".rsrc":
            vsize, rva, raw_sz, raw_off = struct.unpack_from("<IIII", data, off + 8)
            rsrc_sec = (rva, raw_off, raw_sz)
            break
    if not rsrc_sec:
        return None
    rsrc_rva, rsrc_raw, rsrc_sz = rsrc_sec
    rsrc = data[rsrc_raw:rsrc_raw + rsrc_sz]

    def find_entry(dir_off: int, target_id: int) -> tuple[bool, int] | None:
        if dir_off + 16 > len(rsrc):
            return None
        n_named, n_id = struct.unpack_from("<HH", rsrc, dir_off + 12)
        base = dir_off + 16 + n_named * 8
        for i in range(n_id):
            e_off = base + i * 8
            if e_off + 8 > len(rsrc):
                break
            eid, val = struct.unpack_from("<II", rsrc, e_off)
            if eid == target_id:
                return (bool(val & 0x80000000), val & 0x7FFFFFFF)
        return None

    # RT_RCDATA (10) -> ID 105 -> first language entry
    rc_dir = find_entry(0, 10)
    if not rc_dir or not rc_dir[0]:
        return None
    id_dir = find_entry(rc_dir[1], 105)
    if not id_dir or not id_dir[0]:
        return None
    lang_off = id_dir[1]
    if lang_off + 24 > len(rsrc):
        return None
    n_named, n_id = struct.unpack_from("<HH", rsrc, lang_off + 12)
    if n_named + n_id == 0:
        return None
    _, data_entry_off = struct.unpack_from("<II", rsrc, lang_off + 16)
    if data_entry_off & 0x80000000:
        return None
    data_rva, data_sz = struct.unpack_from("<II", rsrc, data_entry_off)
    if data_sz != 12:
        return None
    payload_off = data_rva - rsrc_rva
    if payload_off < 0 or payload_off + 12 > len(rsrc):
        return None
    magic, fmt, major, minor, patch = struct.unpack_from("<IHHHH", rsrc, payload_off)
    if magic != 0x54523643 or fmt != 1:
        return None
    return (major, minor, patch)


def run_readobj(args: list[str], target: pathlib.Path) -> str:
    res = subprocess.run(["llvm-readobj", *args, str(target)], capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"llvm-readobj failed on {target}: {res.stderr}")
    return res.stdout


def parse_seh_functions(unwind_text: str) -> set[str]:
    found: set[str] = set()
    cur_fn: str | None = None
    for line in unwind_text.splitlines():
        s = line.strip()
        if s.startswith("StartAddress:"):
            parts = s.split()
            cur_fn = parts[1] if len(parts) >= 2 else None
        elif s.startswith("Handler: __C_specific_handler") and cur_fn:
            found.add(cur_fn)
    return found


def check_step1_safeprobe_seh() -> None:
    obj = OBJ_DIR / "SafeProbe.cpp.obj"
    assert obj.is_file(), f"Missing {obj}"
    unwind = run_readobj(["--unwind"], obj)
    seh_fns = parse_seh_functions(unwind)
    required_substrings = [
        "TryReadPtr",
        "TryWritePtr",
        "TryReadInt32",
        "TryReadRaw",
        "TryStrLenRaw",
    ]
    missing = [req for req in required_substrings if not any(req in fn for fn in seh_fns)]
    assert not missing, f"SafeProbe functions missing __C_specific_handler SEH: {missing} (found={sorted(seh_fns)})"
    print(f"PASS  [Step 1] SafeProbe SEH verified on all {len(required_substrings)}/5 probes: {sorted(seh_fns)}")


def check_step2_veh_jit_popups() -> None:
    # 1) HookEngine must not run ~JitRuntime during DLL_PROCESS_DETACH
    hook_obj = OBJ_DIR / "HookEngine.cpp.obj"
    assert hook_obj.is_file(), f"Missing {hook_obj}"
    syms = run_readobj(["--symbols"], hook_obj)
    assert "JitRuntimeD1Ev" not in syms and "JitRuntimeD2Ev" not in syms, (
        "HookEngine.cpp.obj still references ~JitRuntime() — JIT stubs would be freed in DLL_PROCESS_DETACH!"
    )
    print("PASS  [Step 2a] HookEngine JitRuntime is immortal (no ~JitRuntime destructor in DLL_PROCESS_DETACH)")

    # 2) CrashCallStack uses SetUnhandledExceptionFilter by default
    crash_obj = OBJ_DIR / "CrashCallStack.cpp.obj"
    assert crash_obj.is_file(), f"Missing {crash_obj}"
    crash_syms = run_readobj(["--symbols"], crash_obj)
    assert "SetUnhandledExceptionFilter" in crash_syms, (
        "CrashCallStack.cpp.obj missing SetUnhandledExceptionFilter"
    )
    crash_src = (LOADER_DIR / "DllLoaderRuntime/CrashCallStack.cpp").read_text(encoding="utf-8")
    assert 'EnvFlagEnabled(L"CIV6_ENABLE_VEH")' in crash_src, (
        "AddVectoredExceptionHandler must be gated behind CIV6_ENABLE_VEH"
    )
    print("PASS  [Step 2b] CrashCallStack uses SetUnhandledExceptionFilter by default (VEH opt-in only)")

    # 3) Modal MessageBoxW calls gated under Wine/Proton
    for rel in (
        "DllLoaderRuntime/BootGuard.cpp",
        "DllLoaderRuntime/LoaderUpdate.cpp",
        "DllLoader/ShellBootstrap.cpp",
    ):
        txt = (LOADER_DIR / rel).read_text(encoding="utf-8")
        assert "SuppressModalPopups()" in txt, f"{rel} must gate modal MessageBoxW with SuppressModalPopups()"
    print("PASS  [Step 2c] Modal MessageBoxW calls gated under Wine/Proton in BootGuard/LoaderUpdate/ShellBootstrap")


def check_step3_minhook_batching() -> None:
    mh_obj = BUILD_LOADER / "CMakeFiles/minhook.dir/third_party/minhook/hook.c.obj"
    assert mh_obj.is_file(), f"Missing {mh_obj}"
    mh_syms = run_readobj(["--symbols"], mh_obj)
    for sym in ("MH_SetSkipThreadFreeze", "MH_GetSkipThreadFreeze"):
        assert sym in mh_syms, f"minhook hook.c.obj missing {sym}"

    hook_obj = OBJ_DIR / "HookEngine.cpp.obj"
    hook_syms = run_readobj(["--symbols"], hook_obj)
    for sym in ("BeginHookBatch", "EndHookBatch"):
        assert sym in hook_syms, f"HookEngine.cpp.obj missing {sym}"

    for rel in (
        "DllLoaderRuntime/RuntimeEntry.cpp",
        "DllLoaderRuntime/LoaderHooks.cpp",
        "DllLoaderRuntime/PluginRegistry.cpp",
    ):
        txt = (LOADER_DIR / rel).read_text(encoding="utf-8")
        assert "HookBatchScope" in txt, f"{rel} missing HookBatchScope"
    print("PASS  [Step 3] MinHook skip-freeze toggle & HookEngine::HookBatchScope verified across Stage A/B")


def check_step4_thin_winmm_proxy() -> None:
    proxy_dll = BUILD_LOADER / "winmm.dll"
    assert proxy_dll.is_file(), f"Missing {proxy_dll}"
    size = proxy_dll.stat().st_size
    assert size < 100_000, f"Thin winmm.dll is too large: {size} bytes (expected < 100 KB)"

    # 1) Imports MUST be strictly KERNEL32.dll only
    imp_out = run_readobj(["--coff-imports"], proxy_dll)
    imported_dlls = re.findall(r"Name:\s+(\S+)", imp_out)
    assert [d.lower() for d in imported_dlls] == ["kernel32.dll"], (
        f"Thin winmm.dll must import ONLY kernel32.dll, got: {imported_dlls}"
    )

    # 2) Zero TLS directory
    hdr_out = run_readobj(["--file-headers"], proxy_dll)
    m_tls_rva = re.search(r"TLSTableRVA:\s+(0x[0-9A-Fa-f]+)", hdr_out)
    m_tls_sz = re.search(r"TLSTableSize:\s+(0x[0-9A-Fa-f]+)", hdr_out)
    assert m_tls_rva and int(m_tls_rva.group(1), 16) == 0, f"Thin winmm.dll must have zero TLS RVA: {m_tls_rva}"
    assert m_tls_sz and int(m_tls_sz.group(1), 16) == 0, f"Thin winmm.dll must have zero TLS size: {m_tls_sz}"

    # 3) Exact 198 exports @2..199, zero GLOBALROOT forwarders
    exp_out = run_readobj(["--coff-exports"], proxy_dll)
    ordinals = [int(x) for x in re.findall(r"Ordinal:\s+(\d+)", exp_out)]
    assert len(ordinals) == 198 and ordinals[0] == 2 and ordinals[-1] == 199, (
        f"Expected 198 exports @2..199, got count={len(ordinals)} range={ordinals[:1]}..{ordinals[-1:]}"
    )
    assert "GLOBALROOT" not in exp_out.upper(), "Found GLOBALROOT forwarder in winmm.dll"

    # 4) ProxyThunks.S.obj has valid Win64 SEH unwind entry for __civ6_proxy_resolve_trampoline
    thunks_obj = BUILD_LOADER / "CMakeFiles/Civ6WinmmProxy.dir/DllLoaderRuntime/ProxyThunks.S.obj"
    assert thunks_obj.is_file(), f"Missing {thunks_obj}"
    thunks_unwind = run_readobj(["--unwind"], thunks_obj)
    assert "__civ6_proxy_resolve_trampoline" in thunks_unwind, (
        "ProxyThunks.S missing .seh_proc unwind entry for __civ6_proxy_resolve_trampoline"
    )
    assert "ALLOC_SMALL size=104" in thunks_unwind, (
        f"Expected 0x68 (104) stackalloc unwind code in ProxyThunks.S:\n{thunks_unwind}"
    )

    # 5) RCDATA 105 version stamp present and valid (1.5.5)
    ver = read_rcdata105_version(proxy_dll)
    assert ver == (1, 5, 5), f"Unexpected RCDATA 105 version on thin winmm.dll: {ver}"

    print(
        f"PASS  [Step 4] Thin winmm.dll verified: {size:,} bytes, imports={imported_dlls}, "
        f"TLS=0, exports=198 (@2..199), ProxyThunks .pdata unwind ok, RCDATA 105=v{ver[0]}.{ver[1]}.{ver[2]}"
    )


def check_step5_sync_entry_bootstrap() -> None:
    # 1) EntryTrampoline.S.obj unwind metadata & disassembly checks
    tramp_obj = BUILD_LOADER / "CMakeFiles/Civ6WinmmProxy.dir/WinmmProxy/EntryTrampoline.S.obj"
    assert tramp_obj.is_file(), f"Missing {tramp_obj}"
    tramp_unwind = run_readobj(["--unwind"], tramp_obj)
    assert "__civ6_entry_trampoline" in tramp_unwind, "EntryTrampoline.S missing .seh_proc unwind entry"
    assert "ALLOC_SMALL size=96" in tramp_unwind, (
        f"Expected 0x60 (96) stackalloc in EntryTrampoline.S:\n{tramp_unwind}"
    )
    for reg in ("RAX", "RCX", "RDX", "R8", "R9", "R10", "R11"):
        assert f"PUSH_NONVOL reg={reg}" in tramp_unwind, f"EntryTrampoline.S missing push unwind for {reg}"

    dis = subprocess.run(
        ["llvm-objdump", "-d", "--x86-asm-syntax=intel", str(tramp_obj)],
        capture_output=True, text=True, check=True,
    ).stdout
    assert "xchg" in dis and "ret" in dis and "movaps" in dis, (
        f"EntryTrampoline.S disassembly unexpected:\n{dis}"
    )

    # 2) Civ6DllLoader.runtime.dll exports Civ6Loader_InitStageA @200
    rt_dll = BUILD_LOADER / "Civ6DllLoader.runtime.dll"
    assert rt_dll.is_file(), f"Missing {rt_dll}"
    rt_exp = run_readobj(["--coff-exports"], rt_dll)
    assert "Name: Civ6Loader_InitStageA" in rt_exp, "Civ6DllLoader.runtime.dll missing Civ6Loader_InitStageA export"

    # 3) WinmmProxy.c must not pull any non-KERNEL32 imports even with entry-point patching
    proxy_dll = BUILD_LOADER / "winmm.dll"
    imp_out = run_readobj(["--coff-imports"], proxy_dll)
    imported_dlls = re.findall(r"Name:\s+(\S+)", imp_out)
    assert [d.lower() for d in imported_dlls] == ["kernel32.dll"], (
        f"WinmmProxy after Step 5 must still import ONLY kernel32.dll, got: {imported_dlls}"
    )
    print(
        "PASS  [Step 5] Synchronous EXE entry-point bootstrap verified "
        "(EntryTrampoline .pdata unwind + register-preserving tail jump + Civ6Loader_InitStageA @200)"
    )


def check_step6_ui_dir_isolation() -> None:
    """
    Ensure UiInject extracts & loads Civ6DllLoader_FrontEndUI.{xml,lua} from a
    dedicated read-only subdirectory (Civ6DllLoader/UI/), isolated from runtime
    writes (boot_*.state, config.ini, pdata_cache*.bin) in Civ6DllLoader/.
    Otherwise Civ6's ForgeUI FindFirstChangeNotificationW(..., FALSE, LAST_WRITE)
    + RegisterWaitForSingleObject(..., flags=0) triggers a Wine/Proton ntsync
    waitqueue + wineserver dir_fd_ops async flood livelock.
    """
    rt_dll = BUILD_LOADER / "Civ6DllLoader.runtime.dll"
    assert rt_dll.is_file(), f"Missing {rt_dll}"
    raw = rt_dll.read_bytes()

    isolated_base = "Civ6DllLoader/UI/Civ6DllLoader_FrontEndUI".encode("utf-16-le")
    isolated_dir = "Civ6DllLoader\\UI\x00".encode("utf-16-le")
    unsafe_base = "Civ6DllLoader/Civ6DllLoader_FrontEndUI\x00".encode("utf-16-le")

    assert isolated_base in raw, (
        "Civ6DllLoader.runtime.dll missing isolated UI base name 'Civ6DllLoader/UI/Civ6DllLoader_FrontEndUI'"
    )
    assert isolated_dir in raw, (
        "Civ6DllLoader.runtime.dll missing isolated UI extract dir 'Civ6DllLoader\\\\UI'"
    )
    assert unsafe_base not in raw, (
        "Civ6DllLoader.runtime.dll still references non-isolated 'Civ6DllLoader/Civ6DllLoader_FrontEndUI'"
    )
    print(
        "PASS  [Step 6] UiInject directory isolation verified "
        "(UI assets in Civ6DllLoader/UI/, separated from mutable boot_*.state / config.ini / pdata_cache*.bin)"
    )


def check_step7_split_proxy_bootstrap() -> None:
    """Verify Workshop split-proxy auto-install & self-update support in Shell and Runtime."""
    shell_dll = BUILD_LOADER / "GameCore_XP2_Shell_FinalRelease.dll"
    rt_dll = BUILD_LOADER / "Civ6DllLoader.runtime.dll"
    proxy_dll = BUILD_LOADER / "winmm.dll"
    assert shell_dll.is_file(), f"Missing {shell_dll}"
    assert rt_dll.is_file(), f"Missing {rt_dll}"
    assert proxy_dll.is_file(), f"Missing {proxy_dll}"

    shell_raw = shell_dll.read_bytes()
    rt_raw = rt_dll.read_bytes()
    proxy_pkg_u16 = "Civ6DllLoader.proxy.dll\x00".encode("utf-16-le")
    rt_tmp_u16 = "Civ6DllLoader.runtime.tmp\x00".encode("utf-16-le")
    rt_old_u16 = "Civ6DllLoader.runtime_Old.dll\x00".encode("utf-16-le")

    assert proxy_pkg_u16 in shell_raw, "Shell DLL missing Civ6DllLoader.proxy.dll split-proxy lookup"
    assert rt_tmp_u16 in shell_raw, "Shell DLL missing Civ6DllLoader.runtime.tmp staging"
    assert proxy_pkg_u16 in rt_raw, "Runtime DLL missing Civ6DllLoader.proxy.dll split self-update"
    assert rt_old_u16 in rt_raw, "Runtime DLL missing Civ6DllLoader.runtime_Old.dll cleanup/backup"
    usage_src = (LOADER_DIR / "DllLoaderRuntime/LoaderUsage.cpp").read_text(encoding="utf-8")
    assert "CIV6_DLL_LOADER_RUNTIME_OLD_FILENAMEW" in usage_src and "RemoveOrRetireFile" in usage_src, (
        "LoaderUsage.cpp must remove/retire companion Civ6DllLoader.runtime.dll on UninstallSelf"
    )

    ver_rt = read_rcdata105_version(rt_dll)
    ver_proxy = read_rcdata105_version(proxy_dll)
    assert ver_rt is not None and ver_rt == ver_proxy, (
        f"RCDATA 105 version mismatch between runtime ({ver_rt}) and proxy ({ver_proxy})"
    )
    print(
        f"PASS  [Step 7] Split-proxy Workshop bootstrap & self-update verified "
        f"(Shell + Runtime + Proxy RCDATA 105=v{ver_rt[0]}.{ver_rt[1]}.{ver_rt[2]})"
    )


def check_step8_built_tools(tools_build_dir: pathlib.Path | None) -> None:
    """Verify native CLI tools are built from source and rva_to_symbol.py works end-to-end."""
    # Verify pure-Python rva_to_symbol.py (no Rust/Cargo toolchain required)
    r2s = LOADER_DIR / "tools/rva_to_symbol.py"
    assert r2s.is_file(), f"Missing {r2s}"
    res_list = subprocess.run([sys.executable, str(r2s), "--list"], capture_output=True, text=True)
    assert res_list.returncode == 0 and "gamecore" in res_list.stdout and "dx11" in res_list.stdout, (
        f"rva_to_symbol.py --list failed: {res_list.stdout} {res_list.stderr}"
    )
    res_q = subprocess.run([sys.executable, str(r2s), "-dx11", "0xF7B10"], capture_output=True, text=True)
    assert res_q.returncode == 0 and "GameCore::LoadDLL" in res_q.stdout, (
        f"rva_to_symbol.py -dx11 0xF7B10 failed: {res_q.stdout} {res_q.stderr}"
    )
    res_chk = subprocess.run(
        [sys.executable, str(r2s), "-dx11", "check", "0xF7B10:GameCore::LoadDLL"],
        capture_output=True, text=True,
    )
    assert res_chk.returncode == 0 and res_chk.stdout.startswith("OK "), (
        f"rva_to_symbol.py check failed: {res_chk.stdout} {res_chk.stderr}"
    )

    if tools_build_dir is not None:
        native_dir = tools_build_dir / "tools"
        for name in ("buildcalc", "hash_selfcheck", "lzma_selftest"):
            bin_path = native_dir / name
            assert bin_path.is_file(), f"Missing native host tool: {bin_path}"

        # Smoke-test lzma_selftest against the runtime symdb container
        symdb_xp = LOADER_DIR / "DllLoaderRuntime/Civ6DllLoader.symdb.bin.xp"
        with tempfile.TemporaryDirectory(prefix="civ6-lzma-test-") as tmpdir:
            out_bin = pathlib.Path(tmpdir) / "symdb.bin"
            res = subprocess.run(
                [str(native_dir / "lzma_selftest"), str(symdb_xp), str(out_bin)],
                capture_output=True, text=True,
            )
            assert res.returncode == 0, f"lzma_selftest failed: {res.stdout} {res.stderr}"
            assert out_bin.read_bytes()[:4] == b"C6SD", "lzma_selftest output missing C6SD magic"

        print(
            "PASS  [Step 8] Native CLI tools & pure-Python rva_to_symbol.py verified "
            "(buildcalc/hash_selfcheck/lzma_selftest + symdb LZMA decode + rva_to_symbol.py smoke tests)"
        )
    else:
        print("PASS  [Step 8] Pure-Python rva_to_symbol.py verified")


def main() -> int:
    global BUILD_LOADER, OBJ_DIR
    ap = argparse.ArgumentParser(description="Verify Civ6DllLoader x64 PE architectural invariants")
    ap.add_argument("--build-dir", type=pathlib.Path, default=None,
                    help="Path to Civ6DllLoader CMake build directory")
    ap.add_argument("--tools-build-dir", type=pathlib.Path, default=None,
                    help="Optional path to native host Civ6DllLoader tools CMake build directory")
    args = ap.parse_args()
    if args.build_dir is not None:
        BUILD_LOADER = args.build_dir.resolve()
        OBJ_DIR = BUILD_LOADER / "CMakeFiles/Civ6DllLoaderRuntime.dir/DllLoaderRuntime"

    check_step1_safeprobe_seh()
    check_step2_veh_jit_popups()
    check_step3_minhook_batching()
    check_step4_thin_winmm_proxy()
    check_step5_sync_entry_bootstrap()
    check_step6_ui_dir_isolation()
    check_step7_split_proxy_bootstrap()
    check_step8_built_tools(args.tools_build_dir.resolve() if args.tools_build_dir else None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
