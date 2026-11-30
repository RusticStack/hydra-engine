//! Processor-spec (`.pspec`) reading: the per-language-variant configuration that sits
//! between the language definition (`.ldefs`) and the compiler spec (`.cspec`).
//!
//! A pspec carries properties, the program-counter register name, context-register
//! defaults, register group assignments, default symbols and segmented-addressing info.
//! P-code injection bodies (`<segmentop>/<pcode>`, `<inject>` payloads) are captured only
//! by name: they belong to the decompiler runtime, which is not ported — decoding them is
//! deferred together with the `.sla` PackedFormat work.
//!
//! Reference: `ghidra.app.plugin.processors.sleigh` `ProgramProcessorSpec` /
//! `SleighLanguage` pspec handling in the Java engine.

use crate::cspec::{err, Element, SpecError};

/// A `<symbol>` inside `<default_symbols>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultSymbol {
    /// Symbol name.
    pub name: String,
    /// Address as `space:offset` text (e.g. `ram:0x4`); not resolved against spaces.
    pub address: String,
    /// True when this is an entry point.
    pub entry: bool,
    /// Symbol type attribute (`code_ptr`, ...), empty when absent.
    pub symbol_type: String,
}

/// A `<register>` group assignment inside `<register_data>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterGroup {
    /// Register name.
    pub name: String,
    /// Group (`DEBUG`, `CONTROL`, `HIDDEN`, ...), empty when absent.
    pub group: String,
}

/// `<context_data>`: context-register defaults per address space.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextData {
    /// `<context_set>` entries: (space, name, value) in file order.
    pub context_set: Vec<(String, String, u64)>,
    /// `<tracked_set>` entries: (space, name, value) in file order.
    pub tracked_set: Vec<(String, String, u64)>,
}

/// A `<segmentop>` declaration, without its p-code body (see the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentOp {
    /// Address space the op applies to.
    pub space: String,
    /// Userop name (`segment`, ...).
    pub userop: String,
    /// `farpointer` attribute, empty when absent.
    pub farpointer: String,
}

/// Top-level processor spec.
#[derive(Debug, Clone, Default)]
pub struct ProcessorSpec {
    /// `<property>` key/value pairs in file order.
    pub properties: Vec<(String, String)>,
    /// `<programcounter>` register name, when given.
    pub programcounter: Option<String>,
    /// Context data.
    pub context_data: ContextData,
    /// Register group assignments in file order.
    pub registers: Vec<RegisterGroup>,
    /// Default symbols in file order.
    pub default_symbols: Vec<DefaultSymbol>,
    /// `<segmented_address>` as (space, type) when present.
    pub segmented_address: Option<(String, String)>,
    /// Segment operations (names only, bodies deferred).
    pub segmentops: Vec<SegmentOp>,
}

fn decode_val(s: &str) -> Result<u64, SpecError> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| err(format!("bad hex value '{s}'")))
    } else {
        s.parse::<u64>().map_err(|_| err(format!("bad value '{s}'")))
    }
}

fn parse_context(el: &Element, out: &mut Vec<(String, String, u64)>) -> Result<(), SpecError> {
    let space = el.attr("space").unwrap_or("ram").to_string();
    for set in el.children_named("set") {
        let name = set
            .attr("name")
            .ok_or_else(|| err("<set> misses its name"))?
            .to_string();
        let val = decode_val(set.attr("val").ok_or_else(|| err("<set> misses its val"))?)?;
        out.push((space.clone(), name, val));
    }
    Ok(())
}

impl ProcessorSpec {
    /// Parse one pspec document.
    ///
    /// # Errors
    ///
    /// [`SpecError`] on malformed XML, a missing required attribute or a bad integer.
    pub fn parse(text: &str) -> Result<ProcessorSpec, SpecError> {
        let root = Element::parse_document(text)?;
        if root.name != "processor_spec" {
            return Err(err("root element is not <processor_spec>"));
        }
        let mut spec = ProcessorSpec::default();
        for el in &root.children {
            match el.name.as_str() {
                "properties" => {
                    for p in el.children_named("property") {
                        let key = p
                            .attr("key")
                            .ok_or_else(|| err("<property> misses its key"))?
                            .to_string();
                        let value = p.attr("value").unwrap_or("").to_string();
                        spec.properties.push((key, value));
                    }
                }
                "programcounter" => {
                    spec.programcounter = el.attr("register").map(str::to_string);
                }
                "context_data" => {
                    for sub in &el.children {
                        match sub.name.as_str() {
                            "context_set" => parse_context(sub, &mut spec.context_data.context_set)?,
                            "tracked_set" => parse_context(sub, &mut spec.context_data.tracked_set)?,
                            _ => {}
                        }
                    }
                }
                "register_data" => {
                    for r in el.children_named("register") {
                        spec.registers.push(RegisterGroup {
                            name: r
                                .attr("name")
                                .ok_or_else(|| err("<register> misses its name"))?
                                .to_string(),
                            group: r.attr("group").unwrap_or("").to_string(),
                        });
                    }
                }
                "default_symbols" => {
                    for s in el.children_named("symbol") {
                        spec.default_symbols.push(DefaultSymbol {
                            name: s
                                .attr("name")
                                .ok_or_else(|| err("<symbol> misses its name"))?
                                .to_string(),
                            address: s.attr("address").unwrap_or("").to_string(),
                            entry: matches!(s.attr("entry"), Some("true" | "yes" | "1")),
                            symbol_type: s.attr("type").unwrap_or("").to_string(),
                        });
                    }
                }
                "segmented_address" => {
                    spec.segmented_address = Some((
                        el.attr("space").unwrap_or("ram").to_string(),
                        el.attr("type").unwrap_or("").to_string(),
                    ));
                }
                "segmentop" => {
                    spec.segmentops.push(SegmentOp {
                        space: el.attr("space").unwrap_or("ram").to_string(),
                        userop: el
                            .attr("userop")
                            .ok_or_else(|| err("<segmentop> misses its userop"))?
                            .to_string(),
                        farpointer: el.attr("farpointer").unwrap_or("").to_string(),
                    });
                }
                _ => {}
            }
        }
        Ok(spec)
    }
}

/// Convenience: the value of a `<property>` by key.
impl ProcessorSpec {
    /// The first `<property>` value for `key`, if any.
    pub fn property(&self, key: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}
