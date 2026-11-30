//! Smoke tests parsing real spec files: the x86-64 Windows cspec with the oracle-generated
//! register table.

use ghidra_lang::cspec::{CompilerSpec, EntryAddress, LanguageInfo, RegisterTable, StorageClass};
use std::path::Path;

fn lang_info() -> LanguageInfo {
    let table_text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/registers-x86-64.txt"),
    )
    .unwrap();
    LanguageInfo {
        big_endian: false,
        stack_grows_negative: true,
        stack_right_justified: false,
        registers: RegisterTable::parse_oracle_text(&table_text).unwrap(),
    }
}

fn win_cspec() -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../../Processors/x86/data/languages/x86-64-win.cspec"),
    )
    .unwrap()
}

#[test]
fn x86_64_win_parses() {
    let spec = CompilerSpec::parse(&win_cspec(), &lang_info()).unwrap();
    assert_eq!(spec.default_proto, "__fastcall");
    assert_eq!(spec.stackpointer, "RSP");
    assert!(spec.prototypes.len() >= 2);
    assert!(spec
        .aliases
        .iter()
        .any(|(a, p)| a == "__cdecl" && p == "__fastcall"));
}

#[test]
fn fastcall_input_structure() {
    let spec = CompilerSpec::parse(&win_cspec(), &lang_info()).unwrap();
    let fastcall = spec
        .prototypes
        .iter()
        .find(|p| p.name == "__fastcall")
        .unwrap();
    let input = &fastcall.input;
    // 4 groups of 2 entries (XMM/RCX, XMM1/RDX, XMM2/R8, XMM3/R9) plus the stack spill.
    assert_eq!(input.entries.len(), 9);
    assert_eq!(input.numgroup, 5);
    // First entry of group 0 is the XMM float piece.
    let xmm0 = &input.entries[0];
    assert_eq!(xmm0.storage_class, StorageClass::Float);
    assert_eq!(xmm0.group(), 0);
    match &xmm0.address {
        EntryAddress::Simple(v) => {
            assert_eq!(v.space, "register");
            assert_eq!(v.offset, 0x1200);
            assert_eq!(v.size, 8);
        }
        other => panic!("unexpected: {other:?}"),
    }
    // The stack spill entry consumes its own group.
    let spill = input.entries.last().unwrap();
    assert!(spill.is_stack_spill());
    assert_eq!(spill.alignment, 8);
    // The output RAX entry resolves to offset 0.
    let rax = &fastcall.output.entries[1];
    assert_eq!(rax.storage_class, StorageClass::General);
    match &rax.address {
        EntryAddress::Simple(v) => {
            assert_eq!(v.offset, 0);
            assert_eq!(v.size, 8);
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn struct_rules_present() {
    let spec = CompilerSpec::parse(&win_cspec(), &lang_info()).unwrap();
    let fastcall = spec
        .prototypes
        .iter()
        .find(|p| p.name == "__fastcall")
        .unwrap();
    // The struct-size conversion rule plus the implicit pointermax rule.
    assert!(fastcall
        .input
        .rules
        .iter()
        .any(|r| r.datatype == "struct" && r.sizes == vec![3, 5, 6, 7]));
    assert!(fastcall
        .output
        .rules
        .iter()
        .any(|r| r.datatype == "struct"));
}
