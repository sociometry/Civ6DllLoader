#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""export_materials.py — 从当前 IDB 直接导出 gen_symdb_json.py 所需素材（在 IDA 内运行）。

免去手动 IDA 导出：一条脚本产出三个素材文件——
    <prefix>_DemangledFunctions.txt   函数名(demangled) / 段 / 起点 / 长度
    <prefix>_MangledFunctions.txt     函数名(mangled)   / 段 / 起点 / 长度
    <prefix>_rdata.asm                .rdata 反汇编 listing（vtable 来源）

函数表：遍历 Functions()，get_name 取 mangled、demangle_name(MNG_SHORT_FORM) 取
demangled（无 mangled 者直接用 IDA 原名，含 :: 的模板名保留 ::）。
asm：遍历 .rdata 的 Heads，generate_disassembly 生成 listing，去掉段名前缀。
产物格式与 gen_symdb_json.py 的 read_func_table / collect_asm_items 兼容。

运行方式（IDA File > Script file... 或 MCP py_exec_file）：
  配置优先级：脚本旁 export_materials.job.json > 环境变量 > 默认。
    job.json: {"out": "<输出目录>", "prefix": "<前缀>"}
    环境变量: CIV6_EXPORT_OUT / CIV6_EXPORT_PREFIX
    默认:     out=tools/materials，prefix=输入文件名去扩展（GameCore_* 归一为 GameCore）

导出后接 gen_symdb_json.py 生成 symdb（见 tools/README.md 产线）。
"""
import idautils, ida_name, ida_funcs, ida_segment, ida_lines, ida_bytes, idaapi
import os, re, json

HERE = os.path.dirname(os.path.abspath(__file__)) if "__file__" in dir() else r"E:\WorkSpace\Civ6\Civ6DllLoader\tools"


def _config():
    out = os.environ.get("CIV6_EXPORT_OUT")
    prefix = os.environ.get("CIV6_EXPORT_PREFIX")
    job = os.path.join(HERE, "export_materials.job.json")
    if os.path.isfile(job):
        try:
            j = json.load(open(job, encoding="utf-8"))
            out = out or j.get("out")
            prefix = prefix or j.get("prefix")
        except Exception:
            pass
    if not out:
        out = os.path.join(HERE, "materials")
    if not prefix:
        base = os.path.splitext(os.path.basename(idaapi.get_input_file_path()))[0]
        prefix = "GameCore" if base.startswith("GameCore") else base
    return out, prefix


def export_functions(out, prefix):
    dem = ["Function name\tSegment\tStart\tLength"]
    man = ["Function name\tSegment\tStart\tLength"]
    n = 0
    for ea in idautils.Functions():
        raw = ida_name.get_name(ea)
        d = ida_name.demangle_name(raw, ida_name.MNG_SHORT_FORM)
        seg = ida_segment.getseg(ea)
        sn = ida_segment.get_segm_name(seg) if seg else "?"
        f = ida_funcs.get_func(ea)
        sz = f.size() if f else 0
        start = "%016X" % ea
        length = "%08X" % sz
        dem.append("%s\t%s\t%s\t%s" % (d if d else raw, sn, start, length))
        man.append("%s\t%s\t%s\t%s" % (raw, sn, start, length))
        n += 1
    open(os.path.join(out, prefix + "_DemangledFunctions.txt"), "w", encoding="utf-8").write("\n".join(dem))
    open(os.path.join(out, prefix + "_MangledFunctions.txt"), "w", encoding="utf-8").write("\n".join(man))
    return n


def export_rdata(out, prefix):
    seg = None
    for s in idautils.Segments():
        if ida_segment.get_segm_name(ida_segment.getseg(s)) == ".rdata":
            seg = ida_segment.getseg(s)
            break
    if seg is None:
        return 0
    pref_re = re.compile(r"^\.[\w$]+:")
    lines = ["; .rdata listing exported via IDA (generate_disassembly)"]
    n = 0
    for ea in idautils.Heads(seg.start_ea, seg.end_ea):
        _n, txt = ida_lines.generate_disassembly(ea, 30, 0, True)
        for ln in txt:
            if ln.startswith(".ERROR"):
                continue
            lines.append(pref_re.sub("", ln))
        n += 1
    open(os.path.join(out, prefix + "_rdata.asm"), "w", encoding="utf-8").write("\n".join(lines))
    return n


def _scan_text_runs(minlen=3, maxlen=200):
    """扫描 .rdata/.data 里 NUL 结尾的可打印 ASCII 段。

    不依赖 idautils.Strings()：IDA 的字符串列表有条数上限，且只有在数据被标成
    字符串类型时才收录——实测大量字面量被标成了结构体类型（如 aLocModifierObj
    被标成 Vector<...>）而整类丢失。按字节扫描可绕开这两个问题。
    """
    runs = []
    for seg in idautils.Segments():
        sg = ida_segment.getseg(seg)
        if sg is None:
            continue
        if ida_segment.get_segm_name(sg) not in (".rdata", ".data"):
            continue
        ea = sg.start_ea
        end = sg.end_ea
        run = None
        while ea < end:
            b = ida_bytes.get_byte(ea)
            if 0x20 <= b <= 0x7E:
                if run is None:
                    run = ea
            else:
                if b == 0 and run is not None:
                    ln = ea - run
                    if minlen <= ln <= maxlen:
                        raw = ida_bytes.get_bytes(run, ln)
                        if raw:
                            try:
                                runs.append((run, raw.decode("ascii")))
                            except Exception:
                                pass
                run = None
            ea += 1
    return runs


def export_strings(out, prefix, minlen=3):
    """函数 -> 按引用顺序的字符串列表（<prefix>_FuncStrings.json）。

    遍历扫描出的可打印段，对每段起始地址做 XrefsTo 反查引用指令所属函数，
    按引用指令地址排序，记录该函数引用的每一个字符串（含重复，按序）。
    """
    ib = idaapi.get_imagebase()
    refs = {}
    for ea, txt in _scan_text_runs(minlen):
        for ref in idautils.XrefsTo(ea, 0):
            f = ida_funcs.get_func(ref.frm)
            if not f:
                continue
            frva = f.start_ea - ib
            refs.setdefault(frva, []).append((ref.frm, txt))
    data = {}
    for frva, lst in refs.items():
        lst.sort(key=lambda x: x[0])
        data["%X" % frva] = [t for _, t in lst]
    open(os.path.join(out, prefix + "_FuncStrings.json"), "w", encoding="utf-8").write(
        json.dumps(data, ensure_ascii=False))
    return len(data)


def main():
    out, prefix = _config()
    os.makedirs(out, exist_ok=True)
    nf = export_functions(out, prefix)
    na = export_rdata(out, prefix)
    ns = export_strings(out, prefix)
    print("[export_materials] prefix=%s funcs=%d rdata_items=%d str_funcs=%d -> %s" % (prefix, nf, na, ns, out))


main()
