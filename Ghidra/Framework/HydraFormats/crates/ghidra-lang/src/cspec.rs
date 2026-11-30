//! Compiler spec (`.cspec`) model and parsing, mirroring the Java classes
//! `BasicCompilerSpec`, `ParamListStandard`, `ParamEntry` and `BasicPrototypeModel`
//! closely enough that behavior can be oracle-diffed piece by piece.
//!
//! Register resolution happens during parsing exactly as in Java (overlap resolution of
//! `ParamEntry` ranges needs concrete addresses), so the parser is given a
//! [`RegisterTable`] for the language and the handful of language/compiler properties
//! that affect entry flags.

use crate::xml::{Event, Parser};
use std::collections::HashMap;
use std::fmt;

/// Error type for spec parsing: either malformed XML or a spec-level violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecError {
    /// Byte position in the input when known.
    pub position: usize,
    /// What was wrong.
    pub message: String,
}

impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "spec error at byte {}: {}", self.position, self.message)
    }
}

impl std::error::Error for SpecError {}

pub(crate) fn err(message: impl Into<String>) -> SpecError {
    SpecError {
        position: 0,
        message: message.into(),
    }
}

/// Data-type class for the purpose of assigning storage (Java `StorageClass`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StorageClass {
    /// General purpose.
    General,
    /// Floating-point data-types.
    Float,
    /// Pointer data-types.
    Ptr,
    /// Class for hidden return values.
    HiddenRet,
    /// Vector data-types.
    Vector,
    /// Architecture specific class 1.
    Class1,
    /// Architecture specific class 2.
    Class2,
    /// Architecture specific class 3.
    Class3,
    /// Architecture specific class 4.
    Class4,
}

impl StorageClass {
    /// The XML/marshal name of the class.
    pub fn name(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::Float => "float",
            Self::Ptr => "ptr",
            Self::HiddenRet => "hiddenret",
            Self::Vector => "vector",
            Self::Class1 => "class1",
            Self::Class2 => "class2",
            Self::Class3 => "class3",
            Self::Class4 => "class4",
        }
    }

    fn from_name(name: &str) -> Option<StorageClass> {
        Some(match name {
            "general" => Self::General,
            "float" => Self::Float,
            "ptr" => Self::Ptr,
            "hiddenret" => Self::HiddenRet,
            "vector" => Self::Vector,
            "class1" => Self::Class1,
            "class2" => Self::Class2,
            "class3" => Self::Class3,
            "class4" => Self::Class4,
            _ => return None,
        })
    }

    /// The ordering value used when entries must be sorted by class (Java `getValue`).
    pub fn value(self) -> i32 {
        match self {
            Self::General => 0,
            Self::Float => 1,
            Self::Ptr => 2,
            Self::HiddenRet => 3,
            Self::Vector => 4,
            Self::Class1 => 100,
            Self::Class2 => 101,
            Self::Class3 => 102,
            Self::Class4 => 103,
        }
    }
}

/// A register as defined by the language: a name mapped to its byte offset and byte size
/// in the register space. The table comes from the compiled sleigh; the oracle generates
/// it (see `oracle/OracleRegisters.java`).
#[derive(Debug, Clone, Default)]
pub struct RegisterTable {
    /// name -> (offset, size in bytes) in the register space.
    pub entries: HashMap<String, (u64, u32)>,
}

impl RegisterTable {
    /// Parse the oracle text format: one `name offset size` triple per line, offset and
    /// size in hex without a prefix. Lines starting with `#` are comments.
    pub fn parse_oracle_text(text: &str) -> Result<RegisterTable, SpecError> {
        let mut entries = HashMap::new();
        for (lineno, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let (Some(name), Some(off), Some(sz), None) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) else {
                return Err(err(format!(
                    "register table line {} is malformed: {line:?}",
                    lineno + 1
                )));
            };
            let offset = u64::from_str_radix(off, 16).map_err(|_| {
                err(format!("register table line {}: bad offset {off:?}", lineno + 1))
            })?;
            let size = u32::from_str_radix(sz, 16).map_err(|_| {
                err(format!("register table line {}: bad size {sz:?}", lineno + 1))
            })?;
            entries.insert(name.to_string(), (offset, size));
        }
        Ok(RegisterTable { entries })
    }

    /// Resolve a register name to (offset, size) in the register space.
    pub fn lookup(&self, name: &str) -> Option<(u64, u32)> {
        self.entries.get(name).copied()
    }
}

/// Language/compiler properties that influence how entries are interpreted. In Java these
/// live on `Language`/`CompilerSpec`; here they are plain inputs.
#[derive(Debug, Clone)]
pub struct LanguageInfo {
    /// True if the language is big endian.
    pub big_endian: bool,
    /// True if the stack grows toward smaller addresses (Java `stackGrowsNegative`).
    pub stack_grows_negative: bool,
    /// True if values on the stack are right justified (Java `isStackRightJustified`).
    pub stack_right_justified: bool,
    /// Register definitions of the language.
    pub registers: RegisterTable,
}

/// A contiguous range in a single address space, or one piece of a join.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarnodeRef {
    /// Space name (`ram`, `register`, `stack`, `unique`, ...).
    pub space: String,
    /// Byte offset within the space.
    pub offset: u64,
    /// Size in bytes.
    pub size: u32,
}

// Manual construction helper since `space` is a String.
impl VarnodeRef {
    fn new(space: &str, offset: u64, size: u32) -> VarnodeRef {
        VarnodeRef {
            space: space.to_string(),
            offset,
            size,
        }
    }
}

/// The address content of a `ParamEntry` after XML resolution (Java `AddressXML`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryAddress {
    /// A single contiguous range.
    Simple(VarnodeRef),
    /// A join of pieces in logical order (most significant first in the file).
    Join {
        /// The pieces.
        pieces: Vec<VarnodeRef>,
        /// Logical size in bytes (the `<addr space="join" size=...>` attribute, 0 = sum of pieces).
        logical_size: u32,
    },
}

// Flag bits, mirroring ParamEntry.
const FORCE_LEFT_JUSTIFY: u32 = 1;
const REVERSE_STACK: u32 = 2;
const SMALLSIZE_ZEXT: u32 = 4;
const SMALLSIZE_SEXT: u32 = 8;
const IS_BIG_ENDIAN: u32 = 16;
const SMALLSIZE_INTTYPE: u32 = 32;
const SMALLSIZE_FLOAT: u32 = 64;
const IS_GROUPED: u32 = 512;
const OVERLAPPING: u32 = 0x400;
const IS_STACKSPILL: u32 = 0x1000;

/// One `ParamEntry`: a resource range parameters can be assigned from.
#[derive(Debug, Clone)]
pub struct ParamEntry {
    /// Restriction on the data-type class this entry matches.
    pub storage_class: StorageClass,
    /// Group slot(s) this entry belongs to.
    pub groups: Vec<usize>,
    /// Resolved address content.
    pub address: EntryAddress,
    /// Minimum allowable match in bytes.
    pub minsize: u32,
    /// Maximum size of the range in bytes.
    pub size: u32,
    /// Slot alignment; 0 means single-use (exclusion) entry.
    pub alignment: u32,
    /// Maximum number of slots in the range.
    pub numslots: u32,
    flags: u32,
}

impl ParamEntry {
    /// The first group slot.
    pub fn group(&self) -> usize {
        self.groups[0]
    }

    /// True for single-use entries (Java `isExclusion`).
    pub fn is_exclusion(&self) -> bool {
        self.alignment == 0
    }

    /// True if allocated in reverse order (positive stack growth).
    pub fn is_reverse_stack(&self) -> bool {
        self.flags & REVERSE_STACK != 0
    }

    /// True if inside a `<group>` element.
    pub fn is_grouped(&self) -> bool {
        self.flags & IS_GROUPED != 0
    }

    /// True if this entry overlaps earlier entries.
    pub fn is_overlap(&self) -> bool {
        self.flags & OVERLAPPING != 0
    }

    /// True for big endian resources.
    pub fn is_big_endian(&self) -> bool {
        self.flags & IS_BIG_ENDIAN != 0
    }

    /// True if values are left justified in their slot (little endian or forced).
    pub fn is_left_justified(&self) -> bool {
        (self.flags & IS_BIG_ENDIAN) == 0 || (self.flags & FORCE_LEFT_JUSTIFY) != 0
    }

    /// True if this is the final stack spill entry.
    pub fn is_stack_spill(&self) -> bool {
        self.flags & IS_STACKSPILL != 0
    }

    /// Does this entry's range intersect `[offset, offset+size)` in the same space.
    /// Mirrors Java `intersects` for the non-join case; join entries test their pieces.
    pub fn intersects(&self, space: &str, offset: u64, size: u64) -> bool {
        if let EntryAddress::Join { pieces, .. } = &self.address {
            let rangeend = offset.wrapping_add(size).wrapping_sub(1);
            for vn in pieces {
                if vn.space != space {
                    continue;
                }
                let vnend = vn.offset + vn.size as u64 - 1;
                if offset < vn.offset && rangeend < vnend {
                    continue;
                }
                if offset > vn.offset && rangeend > vnend {
                    continue;
                }
                return true;
            }
            return false;
        }
        let EntryAddress::Simple(v) = &self.address else {
            return false;
        };
        if v.space != space {
            return false;
        }
        let rangeend = offset.wrapping_add(size).wrapping_sub(1);
        let thisend = v.offset + self.size as u64 - 1;
        if offset < v.offset && rangeend < thisend {
            return false;
        }
        if offset > v.offset && rangeend > thisend {
            return false;
        }
        true
    }

    /// Is the `[offset, offset+size)` range fully contained in this entry (non-join only).
    /// Mirrors Java `containedBy` from the perspective of the other entry.
    pub fn contains_range(&self, space: &str, offset: u64, size: u64) -> bool {
        if let EntryAddress::Join { pieces, .. } = &self.address {
            for vn in pieces {
                if vn.space != space {
                    continue;
                }
                if vn.offset <= offset
                    && offset + size - 1 <= vn.offset + vn.size as u64 - 1
                {
                    return true;
                }
            }
            return false;
        }
        let EntryAddress::Simple(v) = &self.address else {
            return false;
        };
        if v.space != space {
            return false;
        }
        if v.offset > offset {
            return false;
        }
        let range_end = offset.wrapping_add(size).wrapping_sub(1);
        let this_end = v.offset + self.size as u64 - 1;
        this_end <= range_end && v.offset <= offset && this_end >= range_end
            || (v.offset <= offset && this_end >= range_end)
    }
}

/// A `<rule>` within a parameter list: a data-type filter and an action, mirroring
/// Java `ModelRule`. Only the two actions used by real specs exist for now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelRule {
    /// Data-type name the rule applies to (`struct`, `union`, ...); empty = all.
    pub datatype: String,
    /// If non-empty, restrict to these sizes; parsed from the `sizes` attribute.
    pub sizes: Vec<u32>,
    /// The action.
    pub action: RuleAction,
}

/// What a matched rule does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    /// `<convert_to_ptr/>` — pass the type by pointer instead.
    ConvertToPtr,
    /// `<hidden_return/>` — the type is returned through a hidden input pointer.
    HiddenReturn,
    /// `<goto_overflow/>` — continue in the overflow list (rare; parsed but not acted on yet).
    GotoOverflow,
    /// `<dont_care/>` — assign in any matching register (parsed, not acted on yet).
    DontCare,
}

/// A parsed `<input>` or `<output>` parameter list (Java `ParamListStandard`).
#[derive(Debug, Clone)]
pub struct ParamList {
    /// Entries in document order.
    pub entries: Vec<ParamEntry>,
    /// Number of group slots.
    pub numgroup: usize,
    /// Hidden return pointers usurp `this` storage.
    pub thisbeforeret: bool,
    /// Storage in this list is automatically killed by call.
    pub killedbycall: bool,
    /// Metatyped entries in separate resource sections.
    pub split_metatype: bool,
    /// Data-type-driven rules applied before the fallback assignment.
    pub rules: Vec<ModelRule>,
}

/// A `<prototype>` model (Java `BasicPrototypeModel`).
#[derive(Debug, Clone)]
pub struct PrototypeModel {
    /// Model name (`__fastcall`, ...).
    pub name: String,
    /// Implied `this` parameter (`hasthis` attribute or the `__thiscall` name convention,
    /// matching Java's `PrototypeModel` restore/copy logic).
    pub has_this: bool,
    /// Extra bytes popped on return.
    pub extrapop: i32,
    /// Bytes the stack pointer is shifted on call.
    pub stackshift: i32,
    /// Input parameter list.
    pub input: ParamList,
    /// Output (return value) list.
    pub output: ParamList,
    /// Storage preserved across calls.
    pub unaffected: Vec<VarnodeRef>,
    /// Storage destroyed by calls.
    pub killedbycall: Vec<VarnodeRef>,
    /// Ranges local variables may occupy, as (space, first, last).
    pub localrange: Vec<(String, u64, u64)>,
}

/// Top-level compiler spec.
#[derive(Debug, Clone)]
pub struct CompilerSpec {
    /// Data organization sizes.
    pub data_org: DataOrganization,
    /// Stack pointer register name.
    pub stackpointer: String,
    /// Prototype models in file order; the first inside `<default_proto>` is the default.
    pub prototypes: Vec<PrototypeModel>,
    /// Name of the default prototype model.
    pub default_proto: String,
    /// Model aliases: (alias, parent).
    pub aliases: Vec<(String, String)>,
    /// Return address storage if given.
    pub returnaddress: Option<VarnodeRef>,
}

/// `<data_organization>` sizes.
#[derive(Debug, Clone, Default)]
pub struct DataOrganization {
    /// Size of a pointer in bytes.
    pub pointer_size: u32,
    /// Size of `int` in bytes.
    pub integer_size: u32,
    /// Size of `long` in bytes.
    pub long_size: u32,
    /// Size of `long long` in bytes.
    pub long_long_size: u32,
    /// Size of `float` in bytes.
    pub float_size: u32,
    /// Size of `double` in bytes.
    pub double_size: u32,
    /// Size of `long double` in bytes.
    pub long_double_size: u32,
    /// Size of `short` in bytes.
    pub short_size: u32,
    /// Size of `wchar_t` in bytes.
    pub wchar_size: u32,
    /// `<size_alignment_map>`: size in bytes -> alignment, floor-entry semantics
    /// (`DataOrganizationImpl.getSizeAlignment`). Empty means size-based power-of-two defaults.
    pub size_alignment_map: Vec<(u32, u32)>,
    /// `absolute_max_alignment` (0 means unlimited).
    pub absolute_max_alignment: u32,
    /// `machine_alignment` — the maximum useful alignment.
    pub machine_alignment: u32,
    /// `default_alignment` for sizes without a floor entry.
    pub default_alignment: u32,
    /// `default_pointer_alignment` for pointers without a size map entry.
    pub default_pointer_alignment: u32,
}

impl DataOrganization {
    /// `DataOrganizationImpl.getSizeAlignment`: the floor entry of the size-alignment map for
    /// `size`, or `default_alignment` when the map is empty, clamped by the absolute maximum.
    pub fn size_alignment(&self, size: u32) -> u32 {
        let mut alignment = self.default_alignment;
        let mut best_key = 0u32;
        for &(k, v) in &self.size_alignment_map {
            if k <= size && k >= best_key {
                best_key = k;
                alignment = v;
            }
        }
        if self.size_alignment_map.is_empty() {
            // DataOrganizationImpl defaults the map to power-of-two entries 1,2,4,8,16...
            let mut a = 1u32;
            let mut s = size;
            while s > 1 {
                a <<= 1;
                s >>= 1;
            }
            alignment = a.max(1);
            if !size.is_power_of_two() && size > 0 {
                // floor to the largest power-of-two entry not exceeding size
                alignment = 1u32 << (31 - size.leading_zeros());
            }
        }
        if self.absolute_max_alignment != 0 {
            alignment = alignment.min(self.absolute_max_alignment);
        }
        alignment.max(1)
    }
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn decode_int(s: &str) -> Result<i64, SpecError> {
    // SpecXmlUtils.decodeInt accepts decimal and 0x-hex.
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16).map_err(|_| err(format!("bad hex integer {s:?}")))
    } else {
        t.parse::<i64>()
            .map_err(|_| err(format!("bad integer {s:?}")))
    }
}

fn decode_uint(s: &str) -> Result<u64, SpecError> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| err(format!("bad hex integer {s:?}")))
    } else {
        t.parse::<u64>()
            .map_err(|_| err(format!("bad integer {s:?}")))
    }
}

fn decode_bool(s: &str) -> Result<bool, SpecError> {
    match s.trim() {
        "true" | "yes" | "1" => Ok(true),
        "false" | "no" | "0" => Ok(false),
        _ => Err(err(format!("bad boolean {s:?}"))),
    }
}

/// A small tree wrapper so element parsing can be written recursively instead of as a
/// state machine over the pull stream. Built on demand per element.
#[derive(Debug)]
pub struct Element {
    /// Element name.
    pub name: String,
    /// Attributes in document order.
    pub attributes: Vec<(String, String)>,
    /// Children in document order; text/cdata content as `Text`/`Cdata` pseudo-elements
    /// is collapsed into `text`.
    pub children: Vec<Element>,
    /// Concatenated meaningful text content (spec files use it only in a few leaves).
    pub text: String,
}

impl Element {
    /// Attribute lookup by name.
    pub fn attr(&self, name: &str) -> Option<&str> {
        attr(&self.attributes, name)
    }

    /// Iterate child elements with the given name.
    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// Build a tree consuming events until the matching end tag. The initial Start event
    /// must already have been read and is passed in. Returns Err on malformed input.
    pub fn build(
        parser: &mut Parser,
        name: String,
        attributes: Vec<(String, String)>,
        self_closed: bool,
    ) -> Result<Element, SpecError> {
        let mut el = Element {
            name,
            attributes,
            children: Vec::new(),
            text: String::new(),
        };
        if self_closed {
            return Ok(el);
        }
        loop {
            match parser.next_event() {
                Ok(Event::Start {
                    name,
                    attributes,
                    self_closed,
                }) => {
                    let child = Element::build(parser, name, attributes, self_closed)?;
                    el.children.push(child);
                }
                Ok(Event::End { name }) => {
                    if name != el.name {
                        return Err(SpecError {
                            position: parser.position(),
                            message: format!(
                                "end tag </{name}> does not match <{}>",
                                el.name
                            ),
                        });
                    }
                    return Ok(el);
                }
                Ok(Event::Text(t)) | Ok(Event::Cdata(t)) => {
                    el.text.push_str(&t);
                }
                Ok(Event::EndOfDocument) => {
                    return Err(SpecError {
                        position: parser.position(),
                        message: format!("unexpected end of document inside <{}>", el.name),
                    });
                }
                Err(e) => {
                    return Err(SpecError {
                        position: e.position,
                        message: e.message,
                    })
                }
            }
        }
    }

    /// Parse a whole document into its root element.
    pub fn parse_document(input: &str) -> Result<Element, SpecError> {
        let mut parser = Parser::new(input);
        loop {
            match parser.next_event() {
                Ok(Event::Start {
                    name,
                    attributes,
                    self_closed,
                }) => {
                    let root = Element::build(&mut parser, name, attributes, self_closed)?;
                    return Ok(root);
                }
                Ok(Event::EndOfDocument) => {
                    return Err(err("document has no root element"));
                }
                Ok(Event::Text(_)) | Ok(Event::Cdata(_)) => {
                    return Err(err("content before the root element"));
                }
                Ok(Event::End { name }) => {
                    return Err(err(format!("stray end tag </{name}>")));
                }
                Err(e) => {
                    return Err(SpecError {
                        position: e.position,
                        message: e.message,
                    })
                }
            }
        }
    }
}

/// Resolve a `<register>`, `<addr>` or `<varnode>` element into an [`EntryAddress`].
/// Java: `AddressXML.restoreXml`.
fn resolve_address_xml(el: &Element, lang: &LanguageInfo) -> Result<EntryAddress, SpecError> {
    if el.name == "register" {
        let regname = el
            .attr("name")
            .ok_or_else(|| err("missing pentry register name"))?;
        let (offset, size) = lang
            .registers
            .lookup(regname)
            .ok_or_else(|| err(format!("unknown pentry register: {regname}")))?;
        return Ok(EntryAddress::Simple(VarnodeRef::new(
            "register", offset, size,
        )));
    }
    let space = el
        .attr("space")
        .ok_or_else(|| err(format!("<{}> misses the space attribute", el.name)))?;
    if space == "join" {
        let mut pieces = Vec::new();
        let mut pos = 1;
        loop {
            let attrname = format!("piece{pos}");
            let Some(val) = el.attr(&attrname) else { break };
            if !val.contains(':') {
                let (offset, size) = lang
                    .registers
                    .lookup(val)
                    .ok_or_else(|| err(format!("unknown pentry register: {val}")))?;
                pieces.push(VarnodeRef::new("register", offset, size));
            } else {
                let mut parts = val.splitn(3, ':');
                let (Some(spc), Some(off), Some(sz)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    return Err(err(format!("join piece attribute malformed: {val:?}")));
                };
                pieces.push(VarnodeRef::new(
                    spc,
                    decode_uint(off)?,
                    decode_uint(sz)? as u32,
                ));
            }
            pos += 1;
        }
        let logical_size = match el.attr("size") {
            Some(s) => decode_uint(s)? as u32,
            None => 0,
        };
        return Ok(EntryAddress::Join {
            pieces,
            logical_size,
        });
    }
    let offset = decode_uint(
        el.attr("offset")
            .ok_or_else(|| err(format!("<{}> misses the offset attribute", el.name)))?,
    )?;
    let size = match el.attr("size") {
        Some(s) => decode_uint(s)? as u32,
        None => 0,
    };
    Ok(EntryAddress::Simple(VarnodeRef::new(space, offset, size)))
}

impl ParamEntry {
    /// Parse one `<pentry>` element. Mirrors `ParamEntry.restoreXml` including the
    /// join/overlap resolution against the entries parsed so far.
    fn parse(
        el: &Element,
        lang: &LanguageInfo,
        groupid: usize,
        grouped: bool,
        prior: &[ParamEntry],
    ) -> Result<ParamEntry, SpecError> {
        let mut flags: u32 = 0;
        let mut storage_class = StorageClass::General;
        let mut minsize: i64 = -1;
        let mut size: i64 = -1;
        let mut alignment: u32 = 0;
        for (name, value) in &el.attributes {
            match name.as_str() {
                "minsize" => minsize = decode_int(value)?,
                "size" => alignment = decode_int(value)? as u32, // old style
                "align" => alignment = decode_int(value)? as u32,
                "maxsize" => size = decode_int(value)?,
                "storage" | "metatype" => {
                    storage_class = StorageClass::from_name(value)
                        .ok_or_else(|| err(format!("bad storage class {value:?}")))?;
                }
                "extension" => {
                    flags &= !(SMALLSIZE_ZEXT | SMALLSIZE_SEXT | SMALLSIZE_INTTYPE | SMALLSIZE_FLOAT);
                    match value.as_str() {
                        "sign" => flags |= SMALLSIZE_SEXT,
                        "zero" => flags |= SMALLSIZE_ZEXT,
                        "inttype" => flags |= SMALLSIZE_INTTYPE,
                        "float" => flags |= SMALLSIZE_FLOAT,
                        "none" => {}
                        _ => return Err(err(format!("bad extension attribute: {value}"))),
                    }
                }
                _ => return Err(err(format!("unknown paramentry attribute: {name}"))),
            }
        }
        if minsize < 1 || size < minsize {
            return Err(err(format!(
                "paramentry size not specified properly: minsize={minsize} maxsize={size}"
            )));
        }
        if alignment != 0 && alignment == size as u32 {
            alignment = 0;
        }
        // Exactly one child element carrying the address.
        let child = el
            .children
            .first()
            .ok_or_else(|| err("<pentry> has no address child"))?;
        let address = resolve_address_xml(child, lang)?;
        // maxsize may not exceed the memory range when the range is sized.
        let range_size = match &address {
            EntryAddress::Simple(v) => v.size,
            EntryAddress::Join { pieces, .. } => pieces.iter().map(|p| p.size).sum(),
        };
        if range_size != 0 && size as u32 > range_size {
            return Err(err("<pentry> maxsize is bigger than memory range"));
        }

        if lang.big_endian {
            flags |= IS_BIG_ENDIAN;
        }
        let space_name = match &address {
            EntryAddress::Simple(v) => v.space.clone(),
            EntryAddress::Join { .. } => "join".to_string(),
        };
        let is_stack = space_name == "stack";
        if alignment != 0 {
            if is_stack {
                flags |= IS_STACKSPILL;
            }
        }
        if is_stack && !lang.stack_right_justified && lang.big_endian {
            flags |= FORCE_LEFT_JUSTIFY;
        }
        if !lang.stack_grows_negative {
            flags |= REVERSE_STACK;
            if alignment != 0 && (size as u32 % alignment) != 0 {
                return Err(err(
                    "for positive stack growth, <pentry> size must match alignment",
                ));
            }
        }
        if grouped {
            flags |= IS_GROUPED;
        }
        let numslots = if alignment != 0 {
            size as u32 / alignment
        } else {
            1
        };
        let mut entry = ParamEntry {
            storage_class,
            groups: vec![groupid],
            address,
            minsize: minsize as u32,
            size: size as u32,
            alignment,
            numslots,
            flags,
        };
        entry.resolve_join_or_overlap(prior)?;
        Ok(entry)
    }

    /// Mirror of `resolveJoin`/`resolveOverlap`: recompute the group set when this entry
    /// overlaps earlier entries.
    fn resolve_join_or_overlap(&mut self, prior: &[ParamEntry]) -> Result<(), SpecError> {
        let is_join = matches!(self.address, EntryAddress::Join { .. });
        let (space, offset, size) = match &self.address {
            EntryAddress::Simple(v) => (v.space.clone(), v.offset, self.size as u64),
            EntryAddress::Join { pieces, .. } => {
                // resolveJoin: collect groups of entries whose storage matches a piece exactly.
                let mut newset: Vec<usize> = Vec::new();
                for piece in pieces {
                    for prev in prior.iter().rev() {
                        if let EntryAddress::Simple(pv) = &prev.address {
                            if pv.space == piece.space
                                && pv.offset == piece.offset
                                && prev.size == piece.size
                            {
                                for g in &prev.groups {
                                    if !newset.contains(g) {
                                        newset.push(*g);
                                    }
                                }
                                break;
                            }
                        }
                    }
                }
                if newset.is_empty() {
                    return Err(err(
                        "<pentry> join must overlap at least one previous entry",
                    ));
                }
                newset.sort_unstable();
                self.groups = newset;
                self.flags |= OVERLAPPING;
                return Ok(());
            }
        };
        let _ = is_join;
        let mut newset: Vec<usize> = Vec::new();
        for prev in prior {
            if !prev.intersects(&space, offset, size) {
                continue;
            }
            // Java: contains(otherEntry) — this entry fully contains the earlier one.
            let contained = match (&self.address, &prev.address) {
                (EntryAddress::Simple(_), EntryAddress::Simple(pv)) => {
                    // self contains prev: use contains_range semantics inverted.
                    let this_v = match &self.address {
                        EntryAddress::Simple(v) => v,
                        EntryAddress::Join { .. } => unreachable!(),
                    };
                    pv.space == this_v.space
                        && this_v.offset <= pv.offset
                        && pv.offset + prev.size as u64 <= this_v.offset + self.size as u64
                }
                (EntryAddress::Join { .. }, _) => false,
                _ => false,
            };
            if contained {
                if prev.is_overlap() {
                    continue; // already counted through the overlapped entry
                }
                for g in &prev.groups {
                    if !newset.contains(g) {
                        newset.push(*g);
                    }
                }
            } else {
                return Err(err("illegal overlap of <pentry> in compiler spec"));
            }
        }
        if newset.is_empty() {
            return Ok(()); // no overlaps
        }
        newset.sort_unstable();
        self.groups = newset;
        self.flags |= OVERLAPPING;
        Ok(())
    }
}

impl ParamList {
    /// Parse an `<input>` or `<output>` element. Mirrors `ParamListStandard.restoreXml`.
    fn parse(el: &Element, lang: &LanguageInfo) -> Result<ParamList, SpecError> {
        let mut entries: Vec<ParamEntry> = Vec::new();
        let mut numgroup: usize = 0;
        let mut thisbeforeret = false;
        let mut killedbycall = false;
        let mut split_metatype = true;
        let mut pointermax = 0i64;
        if let Some(a) = el.attr("pointermax") {
            pointermax = decode_int(a)?;
        }
        if let Some(a) = el.attr("thisbeforeretpointer") {
            thisbeforeret = decode_bool(a)?;
        }
        if let Some(a) = el.attr("killedbycall") {
            killedbycall = decode_bool(a)?;
        }
        if let Some(a) = el.attr("separatefloat") {
            split_metatype = decode_bool(a)?;
        }

        let mut rules: Vec<ModelRule> = Vec::new();
        for child in &el.children {
            match child.name.as_str() {
                "pentry" => {
                    let lastclass = entries
                        .last()
                        .map(|e| {
                            if e.is_grouped() {
                                StorageClass::General
                            } else {
                                e.storage_class
                            }
                        })
                        .unwrap_or(StorageClass::Class4);
                    let entry = ParamEntry::parse(child, lang, numgroup, false, &entries)?;
                    if split_metatype {
                        let currentclass = entry.storage_class;
                        if lastclass != currentclass && lastclass.value() < currentclass.value()
                        {
                            return Err(err(
                                "parameter list entries must be ordered by storage class",
                            ));
                        }
                    }
                    if child
                        .children
                        .first()
                        .is_some_and(|c| c.attr("space") == Some("stack"))
                    {
                        // spacebase tracking is not needed for assignment
                    }
                    let maxgroup = entry.groups.last().copied().unwrap_or(0) + 1;
                    if maxgroup > numgroup {
                        numgroup = maxgroup;
                    }
                    entries.push(entry);
                }
                "group" => {
                    let basegroup = numgroup;
                    let mut group_entries = Vec::new();
                    for sub in child.children_named("pentry") {
                        let entry = ParamEntry::parse(sub, lang, basegroup, true, &entries)?;
                        if matches!(entry.address, EntryAddress::Join { .. }) {
                            return Err(err(
                                "<pentry> in the join space not allowed in <group> tag",
                            ));
                        }
                        let maxgroup = entry.groups.last().copied().unwrap_or(0) + 1;
                        if maxgroup > numgroup {
                            numgroup = maxgroup;
                        }
                        entries.push(entry.clone());
                        group_entries.push(entry);
                    }
                    // Group distinguishability (Java ParamEntry.orderWithinGroup) is a
                    // load-time sanity check; skipping it does not change semantics, but
                    // malformed files would mis-assign. Left as a later strictness pass.
                    let _ = group_entries;
                }
                "rule" => {
                    rules.push(parse_rule(child)?);
                }
                other => {
                    return Err(err(format!(
                        "unexpected <{other}> in parameter list"
                    )));
                }
            }
        }
        if pointermax > 0 {
            // Java adds an implicit convert-to-pointer rule for oversized types.
            rules.push(ModelRule {
                datatype: String::new(),
                sizes: vec![], // means: size > pointermax
                action: RuleAction::ConvertToPtr,
            });
        }
        Ok(ParamList {
            entries,
            numgroup,
            thisbeforeret,
            killedbycall,
            split_metatype,
            rules,
        })
    }
}

fn parse_rule(el: &Element) -> Result<ModelRule, SpecError> {
    let mut datatype = String::new();
    let mut sizes = Vec::new();
    let mut action = None;
    for child in &el.children {
        match child.name.as_str() {
            "datatype" => {
                datatype = child
                    .attr("name")
                    .unwrap_or_default()
                    .to_string();
                if let Some(sz) = child.attr("sizes") {
                    for part in sz.split(',') {
                        sizes.push(
                            decode_int(part)? as u32,
                        );
                    }
                }
            }
            "convert_to_ptr" => action = Some(RuleAction::ConvertToPtr),
            "hidden_return" => action = Some(RuleAction::HiddenReturn),
            "goto_overflow" => action = Some(RuleAction::GotoOverflow),
            "dont_care" => action = Some(RuleAction::DontCare),
            _ => {}
        }
    }
    let action = action.ok_or_else(|| err("<rule> has no action"))?;
    Ok(ModelRule {
        datatype,
        sizes,
        action,
    })
}

/// Resolve a `<varnode>`/`<register>` list element used in `<unaffected>`/`<killedbycall>`.
fn resolve_varnode_ref(el: &Element, lang: &LanguageInfo) -> Result<VarnodeRef, SpecError> {
    match resolve_address_xml(el, lang)? {
        EntryAddress::Simple(v) => Ok(v),
        EntryAddress::Join { .. } => Err(err("join not allowed in varnode list")),
    }
}

impl PrototypeModel {
    fn parse(el: &Element, lang: &LanguageInfo) -> Result<PrototypeModel, SpecError> {
        let name = el
            .attr("name")
            .ok_or_else(|| err("<prototype> misses its name"))?
            .to_string();
        let extrapop = match el.attr("extrapop") {
            Some(a) => decode_int(a)? as i32,
            None => 0,
        };
        let stackshift = match el.attr("stackshift") {
            Some(a) => decode_int(a)? as i32,
            None => 0,
        };
        let mut input = None;
        let mut output = None;
        let mut unaffected = Vec::new();
        let mut killedbycall = Vec::new();
        let mut localrange = Vec::new();
        for child in &el.children {
            match child.name.as_str() {
                "input" => input = Some(ParamList::parse(child, lang)?),
                "output" => output = Some(ParamList::parse(child, lang)?),
                "unaffected" => {
                    for sub in &child.children {
                        unaffected.push(resolve_varnode_ref(sub, lang)?);
                    }
                }
                "killedbycall" => {
                    for sub in &child.children {
                        killedbycall.push(resolve_varnode_ref(sub, lang)?);
                    }
                }
                "localrange" => {
                    for sub in child.children_named("range") {
                        let space = sub.attr("space").unwrap_or("stack").to_string();
                        let first = match sub.attr("first") {
                            Some(a) => decode_uint(a)?,
                            None => 0,
                        };
                        let last = match sub.attr("last") {
                            Some(a) => decode_uint(a)?,
                            None => u64::MAX,
                        };
                        localrange.push((space, first, last));
                    }
                }
                _ => {}
            }
        }
        // Java derives the implied-this flag from the `hasthis` attribute when present,
        // and the copy constructor additionally forces it for the `__thiscall` name.
        let has_this = matches!(el.attr("hasthis"), Some(a) if decode_bool(a).unwrap_or(false))
            || name == "__thiscall";
        Ok(PrototypeModel {
            name,
            has_this,
            extrapop,
            stackshift,
            input: input.unwrap_or(ParamList {
                entries: Vec::new(),
                numgroup: 0,
                thisbeforeret: false,
                killedbycall: false,
                split_metatype: true,
                rules: Vec::new(),
            }),
            output: output.unwrap_or(ParamList {
                entries: Vec::new(),
                numgroup: 0,
                thisbeforeret: false,
                killedbycall: false,
                split_metatype: true,
                rules: Vec::new(),
            }),
            unaffected,
            killedbycall,
            localrange,
        })
    }
}

impl CompilerSpec {
    /// Parse a `.cspec` document.
    pub fn parse(input: &str, lang: &LanguageInfo) -> Result<CompilerSpec, SpecError> {
        let root = Element::parse_document(input)?;
        if root.name != "compiler_spec" {
            return Err(err(format!(
                "root element is <{}>, not <compiler_spec>",
                root.name
            )));
        }
        let mut data_org = DataOrganization::default();
        let mut stackpointer = String::new();
        let mut prototypes = Vec::new();
        let mut default_proto = String::new();
        let mut aliases = Vec::new();
        let mut returnaddress = None;
        for child in &root.children {
            match child.name.as_str() {
                "data_organization" => {
                    for sub in &child.children {
                        if let Some(value) = sub.attr("value") {
                            let v = decode_int(value)? as u32;
                            match sub.name.as_str() {
                                "pointer_size" => data_org.pointer_size = v,
                                "integer_size" => data_org.integer_size = v,
                                "long_size" => data_org.long_size = v,
                                "long_long_size" => data_org.long_long_size = v,
                                "float_size" => data_org.float_size = v,
                                "double_size" => data_org.double_size = v,
                                "long_double_size" => data_org.long_double_size = v,
                                "short_size" => data_org.short_size = v,
                                "wchar_size" => data_org.wchar_size = v,
                                "absolute_max_alignment" => data_org.absolute_max_alignment = v,
                                "machine_alignment" => data_org.machine_alignment = v,
                                "default_alignment" => data_org.default_alignment = v,
                                "default_pointer_alignment" => data_org.default_pointer_alignment = v,
                                _ => {}
                            }
                        } else if sub.name.as_str() == "size_alignment_map" {
                            for entry in &sub.children {
                                if entry.name.as_str() == "entry" {
                                    if let (Some(sz), Some(al)) = (entry.attr("size"), entry.attr("alignment")) {
                                        data_org
                                            .size_alignment_map
                                            .push((decode_int(sz)? as u32, decode_int(al)? as u32));
                                    }
                                }
                            }
                        }
                    }
                }
                "stackpointer" => {
                    if let Some(reg) = child.attr("register") {
                        stackpointer = reg.to_string();
                    }
                }
                "returnaddress" => {
                    if let Some(sub) = child.children.first() {
                        returnaddress = Some(resolve_varnode_ref(sub, lang)?);
                    }
                }
                "default_proto" | "prototype" => {
                    for sub in &child.children {
                        if sub.name == "prototype" || child.name == "prototype" {
                            let target = if child.name == "prototype" {
                                child
                            } else {
                                sub
                            };
                            let model = PrototypeModel::parse(target, lang)?;
                            if default_proto.is_empty() {
                                default_proto = model.name.clone();
                            }
                            prototypes.push(model);
                            break;
                        }
                    }
                }
                "modelalias" => {
                    if let (Some(a), Some(p)) = (child.attr("name"), child.attr("parent")) {
                        aliases.push((a.to_string(), p.to_string()));
                    }
                }
                _ => {}
            }
        }
        Ok(CompilerSpec {
            data_org,
            stackpointer,
            prototypes,
            default_proto,
            aliases,
            returnaddress,
        })
    }
}
