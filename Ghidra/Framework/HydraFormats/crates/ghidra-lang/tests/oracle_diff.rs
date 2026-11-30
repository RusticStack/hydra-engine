//! Differential test against `oracle/OracleProto.java`: the Rust reproducer parses the
//! same `x86-64-win.cspec`, resolves entries through the same register table and assigns
//! storage for the same datatype matrix. The generated text must match the oracle byte
//! for byte.

use ghidra_lang::assign::{assign_prototype, DataTypeSpec, ParamStorage};
use ghidra_lang::cspec::{
    CompilerSpec, EntryAddress, LanguageInfo, ParamList, PrototypeModel, RegisterTable,
    VarnodeRef,
};
use std::path::Path;

fn lang_info() -> (LanguageInfo, RegisterTable) {
    let table_text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/registers-x86-64.txt"),
    )
    .unwrap();
    let table = RegisterTable::parse_oracle_text(&table_text).unwrap();
    (
        LanguageInfo {
            big_endian: false,
            stack_grows_negative: true,
            stack_right_justified: false,
            registers: table.clone(),
        },
        table,
    )
}

fn win_cspec() -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../Processors/x86/data/languages/x86-64-win.cspec"),
    )
    .unwrap()
}

fn dump_entries(list: &ParamList, tag: &str, out: &mut String) {
    out.push_str(&format!("{tag} numgroup={}\n", list.numgroup));
    for (i, e) in list.entries.iter().enumerate() {
        let groups: Vec<String> = e.groups.iter().map(|g| g.to_string()).collect();
        let (space, base) = match &e.address {
            EntryAddress::Simple(v) => (v.space.clone(), v.offset),
            EntryAddress::Join { .. } => ("join".to_string(), 0),
        };
        out.push_str(&format!(
            "{tag} entry[{i}] groups={} type={} minsize={} size={} align={} exclusion={} space={} base={:x}\n",
            groups.join(","),
            e.storage_class.name(),
            e.minsize,
            e.size,
            e.alignment,
            e.is_exclusion(),
            space,
            base
        ));
    }
}

fn reverse_lookup(table: &RegisterTable, offset: u64, size: u32) -> Option<&str> {
    // Java getRegister(addr, size): exact match on offset and size. When several registers
    // share the pair the lexicographically smallest name wins — deterministic, and the
    // oracle diff flags any case where Java resolves differently.
    let mut best: Option<&str> = None;
    for (name, (off, sz)) in table.entries.iter() {
        if *off == offset && *sz == size {
            match best {
                None => best = Some(name),
                Some(cur) if name.as_str() < cur => best = Some(name),
                _ => {}
            }
        }
    }
    best
}

fn render_storage(storage: &Option<ParamStorage>, table: &RegisterTable) -> String {
    let Some(s) = storage else {
        return "UNASSIGNED".to_string();
    };
    if s.space == "NO_ADDRESS" {
        return "UNASSIGNED".to_string();
    }
    if !s.join_pieces.is_empty() {
        let parts: Vec<String> = s
            .join_pieces
            .iter()
            .map(|(off, sz)| piece_render("register", *off, *sz, table))
            .collect();
        return parts.join(",");
    }
    piece_render(&s.space, s.offset, s.len, table)
}

fn piece_render(space: &str, offset: u64, size: u32, table: &RegisterTable) -> String {
    if space == "register" {
        if let Some(name) = reverse_lookup(table, offset, size) {
            return name.to_string();
        }
    }
    format!("{space}:0x{offset:x}:{size}")
}

fn vn_line(v: &VarnodeRef) -> String {
    format!("  {}:{:x}:{}", v.space, v.offset, v.size)
}

fn case(
    matrix_lines: &mut String,
    proto: &PrototypeModel,
    table: &RegisterTable,
    tag: &str,
    types: &[DataTypeSpec],
) {
    let res = assign_prototype(&proto.input, &proto.output, types, 8);
    matrix_lines.push_str(tag);
    matrix_lines.push(':');
    for (i, storage) in res.iter().enumerate() {
        matrix_lines.push(' ');
        matrix_lines.push_str(&render_storage(storage, table));
    }
    matrix_lines.push('\n');
}

fn case_auto(
    matrix_lines: &mut String,
    proto: &PrototypeModel,
    table: &RegisterTable,
    tag: &str,
    types: &[DataTypeSpec],
) {
    let res = ghidra_lang::assign::assign_prototype_auto(&proto.input, &proto.output, types, 8, true);
    matrix_lines.push_str(tag);
    matrix_lines.push(':');
    for storage in res.iter() {
        matrix_lines.push(' ');
        matrix_lines.push_str(&render_storage(storage, table));
    }
    matrix_lines.push('\n');
}

fn case_auto_this(
    matrix_lines: &mut String,
    proto: &PrototypeModel,
    table: &RegisterTable,
    tag: &str,
    types: &[DataTypeSpec],
) {
    let res = ghidra_lang::assign::assign_prototype_full(
        &proto.input,
        &proto.output,
        types,
        8,
        true,
        proto.has_this,
    );
    matrix_lines.push_str(tag);
    matrix_lines.push(':');
    for storage in res.iter() {
        matrix_lines.push(' ');
        matrix_lines.push_str(&render_storage(storage, table));
    }
    matrix_lines.push('\n');
}

fn retcase(
    matrix_lines: &mut String,
    proto: &PrototypeModel,
    table: &RegisterTable,
    tag: &str,
    dt: DataTypeSpec,
) {
    let res = assign_prototype(&proto.input, &proto.output, &[dt], 8);
    matrix_lines.push_str(tag);
    matrix_lines.push(':');
    matrix_lines.push(' ');
    matrix_lines.push_str(&render_storage(&res[0], table));
    matrix_lines.push('\n');
}

#[test]
fn oracle_x86_64_win_matches() {
    let (info, table) = lang_info();
    let spec = CompilerSpec::parse(&win_cspec(), &info).unwrap();
    let proto = spec
        .prototypes
        .iter()
        .find(|p| p.name == spec.default_proto)
        .unwrap();
    let mut out = String::new();
    out.push_str(&format!("prototype={}\n", proto.name));
    out.push_str(&format!("extrapop={}\n", proto.extrapop));
    out.push_str(&format!("stackshift={}\n", proto.stackshift));
    dump_entries(&proto.input, "input", &mut out);
    dump_entries(&proto.output, "output", &mut out);
    out.push_str("unaffected:\n");
    for v in &proto.unaffected {
        out.push_str(&vn_line(v));
        out.push('\n');
    }
    out.push_str("killedbycall:\n");
    for v in &proto.killedbycall {
        out.push_str(&vn_line(v));
        out.push('\n');
    }

    // The assignment matrix, mirroring OracleProto.java case for case. Element 0 is the
    // return type; the remaining elements are input parameters.
    let char_t = DataTypeSpec::int(1);
    let int_t = DataTypeSpec::int(4);
    let longlong_t = DataTypeSpec::int(8);
    let float_t = DataTypeSpec::float(4);
    let double_t = DataTypeSpec::float(8);
    let ptr_t = DataTypeSpec::ptr(4);

    let mut m = String::new();
    m.push_str("matrix:\n");
    case(&mut m, proto, &table, "char", &[char_t]);
    case(&mut m, proto, &table, "int", &[int_t]);
    case(&mut m, proto, &table, "longlong", &[longlong_t]);
    case(&mut m, proto, &table, "float", &[float_t]);
    case(&mut m, proto, &table, "double", &[double_t]);
    case(&mut m, proto, &table, "ptr", &[ptr_t]);
    for n in 1..=8usize {
        let types = vec![int_t; n];
        case(&mut m, proto, &table, &format!("int-x{n}"), &types);
    }
    for n in (2..=8usize).step_by(2) {
        let mut types = Vec::new();
        for i in 0..n {
            types.push(if i % 2 == 0 { float_t } else { int_t });
        }
        case(&mut m, proto, &table, &format!("floatint-x{n}"), &types);
    }
    for n in 1..=6usize {
        let types = vec![double_t; n];
        case(&mut m, proto, &table, &format!("double-x{n}"), &types);
    }
    for size in 1..=20u32 {
        case(
            &mut m,
            proto,
            &table,
            &format!("struct{size}"),
            &[DataTypeSpec::structure(size)],
        );
    }
    for size in [3u32, 9, 12] {
        case(
            &mut m,
            proto,
            &table,
            &format!("structret{size}-int"),
            &[DataTypeSpec::structure(size), int_t],
        );
        case(
            &mut m,
            proto,
            &table,
            &format!("structret{size}-int-int"),
            &[DataTypeSpec::structure(size), int_t, int_t],
        );
        case(
            &mut m,
            proto,
            &table,
            &format!("structret{size}-float"),
            &[DataTypeSpec::structure(size), float_t],
        );
    }
    for size in [3u32, 9] {
        case_auto(
            &mut m,
            proto,
            &table,
            &format!("auto-structret{size}-int"),
            &[DataTypeSpec::structure(size), int_t],
        );
        case_auto(
            &mut m,
            proto,
            &table,
            &format!("auto-structret{size}-int-int"),
            &[DataTypeSpec::structure(size), int_t, int_t],
        );
    }
    case_auto(&mut m, proto, &table, "auto-int-x2", &[int_t, int_t]);
    case_auto(
        &mut m,
        proto,
        &table,
        "auto-struct4-int",
        &[DataTypeSpec::structure(4), int_t],
    );
    case(&mut m, proto, &table, "int-float-int", &[int_t, float_t, int_t]);
    for size in 1..=12u32 {
        case(
            &mut m,
            proto,
            &table,
            &format!("int-struct{size}"),
            &[int_t, DataTypeSpec::structure(size)],
        );
    }
    for size in 1..=12u32 {
        case(
            &mut m,
            proto,
            &table,
            &format!("int-struct{size}-int"),
            &[int_t, DataTypeSpec::structure(size), int_t],
        );
    }
    case(&mut m, proto, &table, "float-float-int", &[float_t, float_t, int_t]);
    case(
        &mut m,
        proto,
        &table,
        "ptr-ptr-ptr-ptr-ptr",
        &[ptr_t, ptr_t, ptr_t, ptr_t, ptr_t],
    );

    let thiscall = spec
        .prototypes
        .iter()
        .find(|p| p.name == "__thiscall")
        .expect("__thiscall prototype");
    m.push_str("thiscall:\n");
    case_auto_this(&mut m, thiscall, &table, "tc-auto-int-x2", &[int_t, int_t]);
    case_auto_this(
        &mut m,
        thiscall,
        &table,
        "tc-auto-structret9-int",
        &[DataTypeSpec::structure(9), int_t],
    );
    case(&mut m, thiscall, &table, "tc-int-x2", &[int_t, int_t]);
    case(
        &mut m,
        thiscall,
        &table,
        "tc-floatint-x4",
        &[float_t, int_t, float_t, int_t],
    );

    m.push_str("return:\n");
    retcase(&mut m, proto, &table, "char", char_t);
    retcase(&mut m, proto, &table, "int", int_t);
    retcase(&mut m, proto, &table, "longlong", longlong_t);
    retcase(&mut m, proto, &table, "float", float_t);
    retcase(&mut m, proto, &table, "double", double_t);
    retcase(&mut m, proto, &table, "ptr", ptr_t);
    for size in 1..=20u32 {
        retcase(
            &mut m,
            proto,
            &table,
            &format!("struct{size}"),
            DataTypeSpec::structure(size),
        );
    }

    out.push_str(&m);

    let oracle = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/oracleproto-x86-64-win.txt"),
    )
    .unwrap();
    let expected = oracle.replace("\r\n", "\n");
    if out != expected {
        let a: Vec<&str> = out.lines().collect();
        let e: Vec<&str> = expected.lines().collect();
        let mut diffs = String::new();
        let mut count = 0;
        for i in 0..a.len().max(e.len()) {
            let al = a.get(i).copied().unwrap_or("<missing>");
            let el = e.get(i).copied().unwrap_or("<missing>");
            if al != el {
                diffs.push_str(&format!("line {}:\n  oracle: {el}\n  actual: {al}\n", i + 1));
                count += 1;
                if count >= 8 {
                    break;
                }
            }
        }
        panic!("{diffs}\n(actual {} lines, oracle {} lines)", a.len(), e.len());
    }
}
