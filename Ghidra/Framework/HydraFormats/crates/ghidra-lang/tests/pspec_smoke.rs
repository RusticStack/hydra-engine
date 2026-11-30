//! Smoke test: parse the real `x86-64.pspec` / `ARMCortex.pspec` end to end. Element
//! inventory was taken across all pspec files in the tree; these pin the shape.

use ghidra_lang::pspec::ProcessorSpec;
use std::path::Path;

fn read(rel: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../../Processors").join(rel),
    )
    .unwrap()
}

#[test]
fn x86_64_pspec() {
    let spec = ProcessorSpec::parse(&read("x86/data/languages/x86-64.pspec")).unwrap();
    assert_eq!(spec.programcounter.as_deref(), Some("RIP"));
    // Context defaults pin long mode on for the 64-bit variant.
    let long_mode = spec
        .context_data
        .context_set
        .iter()
        .find(|(_, n, _)| n == "longMode")
        .map(|(_, _, v)| *v);
    assert_eq!(long_mode, Some(1));
    assert!(!spec.context_data.tracked_set.is_empty());
    assert!(
        spec.registers.iter().any(|r| r.group == "DEBUG"),
        "DR registers land in the DEBUG group"
    );
    assert!(spec.segmented_address.is_none());
    assert!(spec.segmentops.is_empty());
    assert!(spec.default_symbols.is_empty());
    assert!(spec.property("useOperandReferenceAnalyzerSwitchTables") == Some("true"));
}

#[test]
fn x86_16_segmented() {
    let spec = ProcessorSpec::parse(&read("x86/data/languages/x86-16.pspec")).unwrap();
    let (space, ty) = spec.segmented_address.clone().expect("segmented address info");
    assert_eq!(space, "ram");
    assert_eq!(ty, "protected");
    assert_eq!(spec.segmentops.len(), 1);
    assert_eq!(spec.segmentops[0].userop, "segment");
    assert_eq!(spec.segmentops[0].farpointer, "yes");
}

#[test]
fn arm_cortex_default_symbols() {
    let spec = ProcessorSpec::parse(&read("ARM/data/languages/ARMCortex.pspec")).unwrap();
    assert!(
        spec.default_symbols.len() > 5,
        "the vector table ships as default symbols"
    );
    let reset = spec
        .default_symbols
        .iter()
        .find(|s| s.name == "Reset")
        .expect("Reset symbol");
    assert!(reset.entry);
    assert_eq!(reset.address, "ram:0x4");
    assert_eq!(reset.symbol_type, "code_ptr");
}
