use std::collections::HashMap;
use std::env;
use std::process;

#[derive(Debug, serde::Deserialize)]
struct Entry {
    kind: String,
    demangled: String,
    mangled: String,
    vtable_xrefs: Vec<String>,
    #[serde(default)]
    strings: Vec<String>,
}

/// 编译期嵌入的符号表（zlib 压缩）。
///
/// 三个映像的 JSON 原始体积合计约 30 MB，压缩后约 2.7 MB，因此直接用
/// include_bytes! 打进 .rdata：交付物保持单个 exe，不需要任何 sidecar 文件。
/// 查询时**只解压并解析选中的那一份**，另外两份始终是字节数组，不产生
/// 任何解码/分配开销。
///
/// 用 zlib 而非 lzma：lzma 能再小 1 MB，但纯 Rust 解码慢 4-5 倍（~120 ms vs
/// ~25 ms），对每次查表都要走一遍启动路径的 cli 来说不划算。
///
/// 数据由 tools/gen_rva_map.py 生成（改了 symdb JSON 之后要重新生成并重编译）。
const GAMECORE_Z: &[u8] = include_bytes!("../data/rva_map.gamecore.z");
/// 已匹配新 RVA 集合（tools/gen_matched.py 生成，来自 buildcalc match --dump）。
/// 查询一个 RVA 时，若它不在集合里，说明这一版函数在"旧->新"那次匹配中没对上，
/// 跨版本时可能失效——只作提示，不影响结果。
const MATCHED_GAMECORE_Z: &[u8] = include_bytes!("../data/matched.gamecore.z");
const DX11_Z: &[u8] = include_bytes!("../data/rva_map.dx11.z");
const DX12_Z: &[u8] = include_bytes!("../data/rva_map.dx12.z");
const MATCHED_DX11_Z: &[u8] = include_bytes!("../data/matched.dx11.z");
const MATCHED_DX12_Z: &[u8] = include_bytes!("../data/matched.dx12.z");

/// 一个可查询的映像。
struct Image {
    /// 命令行选择符（不含前导横线），大小写不敏感。
    selector: &'static str,
    /// 与 loader 的 HookImageId 对应的数值，仅用于输出。
    image_id: u32,
    /// 展示名。
    label: &'static str,
    /// 对应的符号表 JSON 文件名，仅用于输出。
    source: &'static str,
    data: &'static [u8],
    /// 已匹配新 RVA 集合（升序，小端 u32 拼接后 zlib 压缩）。
    matched: &'static [u8],
}

const IMAGES: &[Image] = &[
    Image {
        selector: "gamecore",
        image_id: 5,
        label: "GameCoreXP2",
        source: "GameCore.symdb.json",
        data: GAMECORE_Z,
        matched: MATCHED_GAMECORE_Z,
    },
    Image {
        selector: "dx11",
        image_id: 1,
        label: "ExeDx11",
        source: "CivilizationVI.symdb.json",
        data: DX11_Z,
        matched: MATCHED_DX11_Z,
    },
    Image {
        selector: "dx12",
        image_id: 2,
        label: "ExeDx12",
        source: "CivilizationVI_DX12.symdb.json",
        data: DX12_Z,
        matched: MATCHED_DX12_Z,
    },
];

const USAGE: &str = r#"rva_to_symbol - query symbol info for an RVA of a Civ6 image

USAGE:
    rva_to_symbol <IMAGE> [FLAGS] <RVA>...
    rva_to_symbol <IMAGE> [FLAGS] {<RVA>,<RVA>...}...
    rva_to_symbol <IMAGE> [FLAGS] rva <RVA>...
    rva_to_symbol <IMAGE> [FLAGS] symbol <NAME>...
    rva_to_symbol <IMAGE> [FLAGS] string <TEXT>...
    rva_to_symbol <IMAGE> check <RVA>:<NAME>...
    rva_to_symbol -h | --help
    rva_to_symbol --version
    rva_to_symbol --list

QUERY MODES:
    rva      (default)  RVA -> symbol info.
    symbol              symbol name -> RVA. Also accepted as "name".
                        Exact match first; if that misses, falls back to a
                        signature-stripped match ("Foo::Bar(int)" -> "Foo::Bar")
                        and requires it to be unambiguous.
                        One hit prints the full record; several hits (template
                        instantiations, overloads, identical siblings) print
                        "  <rva>  <name>" per line for you to pick from.
    string              substring search (case-sensitive) over every function's
                        referenced strings; prints "  <rva>  <demangled>  [str]"
                        per hit. Also accepted as "strstr".
    check               <RVA>:<NAME> pairs -> verify they correspond.
                        Also accepted as "verify". Prints "OK" when the RVA is
                        in the table and NAME resolves to it (forward lookup,
                        so mangled names work too), otherwise "!!" plus the
                        actual RVA(s) the name maps to.

IMAGE (exactly one is required; the three images have unrelated RVAs, so a
default would silently give wrong answers):
    -gamecore        GameCore_XP2_FinalRelease.dll (image 5)
    -dx11            CivilizationVI.exe           (image 1)
    -dx12            CivilizationVI_DX12.exe      (image 2)
                     Also accepted as --gamecore etc.

POSITIONAL ARGUMENTS:
    <RVA>            Hex RVA, optional 0x/0X prefix (e.g. 0xA130, a130,
                     0X9bade0). Normalized to lowercase "0x"+digits (leading
                     zeros are preserved) and used as the exact key.
    {<RVA>,<RVA>}    Group of RVAs in a single argument, comma-separated.
                     Whitespace around each element is trimmed; an empty
                     element is an error.
    rva              If the first positional argument is exactly "rva", it is
                     ignored. This allows the invocation form "rva <RVA>...".

FLAGS (field selectors; any combination, any position):
    --kind           Output only the kind field.
    --demangled      Output only the demangled field.
    --mangled        Output only the mangled field.
    --vtable_xrefs   Output only the vtable_xrefs field.
    --strings        Output only the strings field (referenced strings).
    -h, --help       Print this help to stdout and exit 0.
    --version        Print "rva_to_symbol <version>" to stdout and exit 0.
    --list           List the embeddable images and exit 0.

OUTPUT:
    One section per query target, in input order, with no blank lines between
    sections. The first line of a section is the normalized RVA. Then one line
    per selected field in the fixed order kind, demangled, mangled,
    vtable_xrefs, strings, each formatted as "  <label>:" left-aligned to width 15
    followed by the value (so values start at column 17). With no field
    selector, all five fields are printed. vtable_xrefs and strings are printed as
    "[elem1, elem2]" (an empty list as "[]"). An RVA not present in the
    selected image prints a single line "<rva>: not found".

EXIT CODES:
    0    every target was found
    1    at least one target was not found (found targets still print)
    2    usage/argument error, or the embedded symbol table could not be
         decoded

The symbol tables are embedded in the executable (zlib-compressed), so this
tool is a single self-contained file; only the selected image is decoded.
"#;

/// 符号名 -> RVA 的反查索引，加载时从同一份数据现建。
///
/// 不单独落盘是因为它只是把 rva 表的 demangled/mangled 反排一遍：62611 条 rva
/// 会导出 81065 个名字，单独存要再压进 2.8 MB（产物体积翻一倍），而现建只要
/// 20 ms 左右 —— 对只在 symbol 查询时才需要它的 cli 来说不值得。
struct NameIndex {
    /// 名字 -> RVA 列表（同名多地址：模板实例化、重载、同码兄弟函数）
    by_name: HashMap<String, Vec<u32>>,
}

impl NameIndex {
    fn build(map: &HashMap<String, Entry>) -> NameIndex {
        let mut by_name: HashMap<String, Vec<u32>> = HashMap::new();
        for (key, e) in map {
            let rva = match parse_key(key) {
                Some(v) => v,
                None => continue,
            };
            for name in [&e.demangled, &e.mangled] {
                if name.is_empty() {
                    continue;
                }
                by_name.entry(name.clone()).or_default().push(rva);
            }
        }
        for v in by_name.values_mut() {
            v.sort_unstable();
            v.dedup();
        }
        NameIndex { by_name }
    }

    /// 精确查名；退一步做"去签名后的唯一匹配"。
    fn lookup(&self, query: &str) -> Vec<(String, u32)> {
        if let Some(list) = self.by_name.get(query) {
            return list.iter().map(|r| (query.to_string(), *r)).collect();
        }
        // 模糊：按"名字去掉参数表后的前缀"匹配，只接受唯一命中。
        let bare = strip_signature(query);
        let mut hits: Vec<(String, u32)> = Vec::new();
        for (name, list) in &self.by_name {
            if strip_signature(name) == bare {
                for rva in list {
                    hits.push((name.clone(), *rva));
                }
            }
        }
        hits.sort_by_key(|(_, r)| *r);
        hits.dedup_by_key(|(_, r)| *r);
        hits
    }
}

/// "Foo::Bar::Baz(int, char const *)" -> "Foo::Bar::Baz"；无参数表时原样返回。
fn strip_signature(name: &str) -> &str {
    match name.find('(') {
        Some(i) => &name[..i],
        None => name,
    }
}

fn parse_key(key: &str) -> Option<u32> {
    u32::from_str_radix(key.trim_start_matches("0x"), 16).ok()
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    let mut positionals: Vec<String> = Vec::new();
    let mut f_kind = false;
    let mut f_demangled = false;
    let mut f_mangled = false;
    let mut f_xrefs = false;
    let mut f_strings = false;
    let mut images: Vec<&'static Image> = Vec::new();
    // 查询模式：None = 按 RVA 查（默认，保持旧行为）
    let mut mode: Option<QueryMode> = None;

    #[derive(Clone, Copy, PartialEq)]
    enum QueryMode {
        Symbol,
        Check,
        Str,
    }

    for a in &args {
        if a.starts_with('-') {
            // 长短横线都接受；先按原样匹配已知的短横线 flag。
            match a.as_str() {
                "--kind" => {
                    f_kind = true;
                    continue;
                }
                "--demangled" => {
                    f_demangled = true;
                    continue;
                }
                "--mangled" => {
                    f_mangled = true;
                    continue;
                }
                "--vtable_xrefs" => {
                    f_xrefs = true;
                    continue;
                }
                "--strings" => {
                    f_strings = true;
                    continue;
                }
                "-h" | "--help" => {
                    print!("{}", USAGE);
                    process::exit(0);
                }
                "--version" => {
                    println!("rva_to_symbol {}", env!("CARGO_PKG_VERSION"));
                    process::exit(0);
                }
                "--list" => {
                    for img in IMAGES {
                        println!(
                            "-{:<9} image={}  {:<14} {}",
                            img.selector, img.image_id, img.label, img.source
                        );
                    }
                    process::exit(0);
                }
                _ => {}
            }
            // 映像选择符：-gamecore / --gamecore / -GameCore 都收。
            let bare = a.trim_start_matches('-').to_ascii_lowercase();
            match IMAGES.iter().find(|i| i.selector == bare) {
                Some(img) => images.push(img),
                None => {
                    eprintln!("error: unknown flag: {}", a);
                    eprintln!("hint: image must be one of -gamecore, -dx11, -dx12");
                    process::exit(2);
                }
            }
        } else {
            positionals.push(a.clone());
        }
    }

    // 子命令：第一个位置参数是 symbol / check 时切模式（rva 是默认，可省略）。
    if let Some(first) = positionals.first().map(String::as_str) {
        match first {
            "symbol" | "name" => {
                mode = Some(QueryMode::Symbol);
                positionals.remove(0);
            }
            "check" | "verify" => {
                mode = Some(QueryMode::Check);
                positionals.remove(0);
            }
            "string" | "strstr" => {
                mode = Some(QueryMode::Str);
                positionals.remove(0);
            }
            _ => {}
        }
    }

    // 必须且只能指定一个映像：三份符号表的 RVA 互不相关，猜一个必然给出错误答案。
    if images.is_empty() {
        eprintln!("error: no image specified");
        eprintln!("hint: pass exactly one of -gamecore, -dx11, -dx12");
        process::exit(2);
    }
    if images.len() > 1 {
        eprintln!("error: more than one image specified");
        eprintln!("hint: pass exactly one of -gamecore, -dx11, -dx12");
        process::exit(2);
    }
    let image = images[0];

    // Optional literal "rva" prefix on the first positional argument.
    if positionals.first().map(String::as_str) == Some("rva") {
        positionals.remove(0);
    }

    if positionals.is_empty() {
        eprint!("{}", USAGE);
        process::exit(2);
    }

    // Expand {} groups, then normalize every token.
    let mut queries: Vec<String> = Vec::new();
    for t in &positionals {
        if t.starts_with('{') {
            if !t.ends_with('}') {
                eprintln!("error: malformed group: {}", t);
                process::exit(2);
            }
            let inner = &t[1..t.len() - 1];
            if inner.is_empty() {
                eprintln!("error: empty group: {}", t);
                process::exit(2);
            }
            for part in inner.split(',') {
                let p = part.trim();
                if p.is_empty() {
                    eprintln!("error: empty element in group: {}", t);
                    process::exit(2);
                }
                queries.push(p.to_string());
            }
        } else {
            queries.push(t.clone());
        }
    }

    // symbol / check 模式的查询串是符号名，不能按 RVA 语法校验，先切过去。
    if mode.is_some() {
        let map = load_image(image);
        match mode {
            Some(QueryMode::Symbol) => run_symbol(&map, &queries, f_kind, f_demangled, f_mangled),
            Some(QueryMode::Check) => run_check(&map, &queries),
            Some(QueryMode::Str) => run_string(&map, &queries),
            _ => unreachable!(),
        }
    }

    let mut norm: Vec<String> = Vec::with_capacity(queries.len());
    for q in &queries {
        match normalize_rva(q) {
            Ok(n) => norm.push(n),
            Err(e) => {
                eprintln!("{}", e);
                process::exit(2);
            }
        }
    }

    // 只解码选中的映像。
    let map = load_image(image);

    let any_selector = f_kind || f_demangled || f_mangled || f_xrefs || f_strings;
    let matched = matched_set(image);
    let mut miss = false;

    for rva in &norm {
        match map.get(rva) {
            Some(e) => {
                println!("{}", rva);
                if let Ok(v) = u32::from_str_radix(rva.trim_start_matches("0x"), 16) {
                    if matched.binary_search(&v).is_err() {
                        println!("{}", MATCH_HINT);
                    }
                }
                if !any_selector || f_kind {
                    println!("  {:<15}{}", "kind:", e.kind);
                }
                if !any_selector || f_demangled {
                    println!("  {:<15}{}", "demangled:", e.demangled);
                }
                if !any_selector || f_mangled {
                    println!("  {:<15}{}", "mangled:", e.mangled);
                }
                if !any_selector || f_xrefs {
                    println!("  {:<15}{}", "vtable_xrefs:", fmt_xrefs(&e.vtable_xrefs));
                }
                if !any_selector || f_strings {
                    println!("  {:<15}{}", "strings:", fmt_xrefs(&e.strings));
                }
            }
            None => {
                println!("{}: not found", rva);
                miss = true;
            }
        }
    }

    process::exit(if miss { 1 } else { 0 });
}

/// symbol 模式：把符号名反查成 RVA。
fn run_symbol(
    map: &HashMap<String, Entry>,
    queries: &[String],
    f_kind: bool,
    f_demangled: bool,
    _f_mangled: bool,
) -> ! {
    let idx = NameIndex::build(map);
    let mut miss = false;
    for q in queries {
        let hits = idx.lookup(q);
        if hits.is_empty() {
            println!("{}: not found", q);
            miss = true;
            continue;
        }
        if hits.len() == 1 {
            let (name, rva) = &hits[0];
            let key = format!("0x{:x}", rva);
            println!("{}", name);
            println!("  {:<15}0x{:X}", "rva:", rva);
            if let Some(e) = map.get(&key) {
                if f_kind || (!f_kind && !f_demangled) {
                    println!("  {:<15}{}", "kind:", e.kind);
                }
                if f_demangled || (!f_kind && !f_demangled) {
                    println!("  {:<15}{}", "demangled:", e.demangled);
                    println!("  {:<15}{}", "mangled:", e.mangled);
                    println!("  {:<15}{}", "vtable_xrefs:", fmt_xrefs(&e.vtable_xrefs));
                    println!("  {:<15}{}", "strings:", fmt_xrefs(&e.strings));
                }
            }
        } else {
            // 同名多地址：列全，让调用方自己挑（模板实例化经常这样）
            println!("{}: {} matches", q, hits.len());
            for (name, rva) in &hits {
                let note = if *name == *q { "" } else { "  (fuzzy)" };
                println!("  0x{:X}  {}{}", rva, name, note);
            }
        }
    }
    process::exit(if miss { 1 } else { 0 });
}

/// check 模式：成对给出 RVA 和符号名，核对它们是否对得上。
///
/// 输入形式：`0x1234:Foo::Bar`，或两个位置参数交替 `0x1234 Foo::Bar`（由调用方
/// 拼成前者）。任一方向不符都算失败，并指出实际值是什么。
/// 字符串反查：扫描所有条目的 strings，子串匹配（大小写敏感），列命中 RVA + 符号。
fn run_string(map: &HashMap<String, Entry>, queries: &[String]) -> ! {
    let mut miss = false;
    for q in queries {
        let mut hits: Vec<(u32, &Entry, &String)> = Vec::new();
        for (key, e) in map {
            let rva = match parse_key(key) {
                Some(v) => v,
                None => continue,
            };
            for s in &e.strings {
                if s.contains(q.as_str()) {
                    hits.push((rva, e, s));
                    break;
                }
            }
        }
        if hits.is_empty() {
            println!("{}: not found", q);
            miss = true;
            continue;
        }
        hits.sort_by_key(|(r, _, _)| *r);
        println!("{}: {} matches", q, hits.len());
        for (rva, e, s) in &hits {
            println!("  0x{:X}  {}  [{}]", rva, e.demangled, s);
        }
    }
    process::exit(if miss { 1 } else { 0 });
}

fn run_check(map: &HashMap<String, Entry>, queries: &[String]) -> ! {
    let idx = NameIndex::build(map);
    let mut bad = false;
    for q in queries {
        let pair = match q.split_once(':') {
            Some((a, b)) if a.trim_start().starts_with("0x") || a.trim().chars().all(|c| c.is_ascii_hexdigit()) => {
                (a.trim().to_string(), b.trim().to_string())
            }
            _ => {
                eprintln!("error: malformed check item: {} (expected RVA:symbol)", q);
                process::exit(2);
            }
        };
        let (rva_tok, name) = pair;
        let key = match normalize_rva(&rva_tok) {
            Ok(k) => k,
            Err(e) => {
                eprintln!("{}", e);
                process::exit(2);
            }
        };
        let rva = parse_key(&key).unwrap_or(0);
        let entry = map.get(&key);
        let name_hits = idx.lookup(&name);
        let name_ok = name_hits.iter().any(|(_, r)| *r == rva);
        match (entry, name_ok) {
            (Some(e), true) => {
                println!("OK  0x{:X}  {}", rva, e.demangled);
            }
            (Some(e), false) => {
                bad = true;
                println!("!!   0x{:X}  {}", rva, e.demangled);
                if name_hits.is_empty() {
                    println!("      符号名查不到：{}", name);
                } else {
                    let actual: Vec<String> = name_hits
                        .iter()
                        .map(|(_, r)| format!("0x{:X}", r))
                        .collect();
                    println!("      符号 {} 实际在：{}", name, actual.join(", "));
                }
            }
            (None, _) => {
                bad = true;
                println!("!!   0x{:X}  该 RVA 在符号表里不存在", rva);
                if !name_hits.is_empty() {
                    let actual: Vec<String> = name_hits.iter().map(|(_, r)| format!("0x{:X}", r)).collect();
                    println!("      符号 {} 实际在：{}", name, actual.join(", "));
                }
            }
        }
    }
    process::exit(if bad { 1 } else { 0 });
}

fn normalize_rva(tok: &str) -> Result<String, String> {
    let rest = tok
        .strip_prefix("0x")
        .or_else(|| tok.strip_prefix("0X"))
        .unwrap_or(tok);
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("error: invalid RVA: {}", tok));
    }
    Ok(format!("0x{}", rest.to_ascii_lowercase()))
}

fn fmt_xrefs(xs: &[String]) -> String {
    if xs.is_empty() {
        return "[]".to_string();
    }
    format!("[{}]", xs.join(", "))
}

/// 解压并解析选中的映像符号表。

/// 解出内嵌的"已匹配新 RVA"集合（升序 u32）。
fn matched_set(image: &Image) -> Vec<u32> {
    let mut raw = Vec::new();
    if zlib_decode(&mut &image.matched[..], &mut raw).is_err() {
        return Vec::new();
    }
    raw.chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

/// 不在集合里时的提示语（数据只覆盖两个特定版本，作用域有限）。
const MATCH_HINT: &str =
    "  NOTE: this RVA is not in the old -> current match table; \n  \
     the function may fail to resolve after a game update.\n  \
     This is derived from matching data between two specific builds, not a general claim.";

fn load_image(image: &Image) -> HashMap<String, Entry> {
    let mut json = Vec::new();
    if zlib_decode(&mut &image.data[..], &mut json).is_err() {
        eprintln!(
            "error: cannot decode embedded symbol table for {} ({})",
            image.selector, image.source
        );
        process::exit(2);
    }
    let raw: HashMap<String, Entry> = serde_json::from_slice(&json).unwrap_or_else(|_| {
        eprintln!(
            "error: cannot parse embedded symbol table for {} ({})",
            image.selector, image.source
        );
        process::exit(2);
    });
    // 键在生成端是 "0x<大写>"；统一小写以配合 normalize_rva 的小写归一化做精确查表。
    raw.into_iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v))
        .collect()
}

/// zlib 解压（flate2 默认走纯 Rust 的 miniz_oxide，无 C 依赖）。
fn zlib_decode(r: &mut dyn std::io::Read, w: &mut Vec<u8>) -> std::io::Result<()> {
    let mut d = flate2::read::ZlibDecoder::new(r);
    std::io::copy(&mut d, w)?;
    Ok(())
}
