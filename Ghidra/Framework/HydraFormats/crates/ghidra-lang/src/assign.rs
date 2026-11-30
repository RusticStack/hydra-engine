//! Parameter storage assignment: the port of `ParamListStandard.assignAddress`/
//! `assignAddressFallback` and `ParamEntry.getAddrBySlot` semantics.
//!
//! The input datatype model is deliberately minimal: assignment only needs the type's
//! storage class, aligned length and alignment, plus the struct/union distinction the
//! model rules match on. Oracle matrices pin behavior byte for byte against the Java
//! engine for real datatypes.

use crate::cspec::{EntryAddress, ParamList, RuleAction, StorageClass};

/// The typeclass of a datatype for assignment purposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeClass {
    /// Integer, enum, and everything not otherwise classified.
    General,
    /// Floating point (`AbstractFloatDataType` in Java).
    Float,
    /// Pointer.
    Ptr,
    /// Structure.
    Struct,
    /// Union.
    Union,
    /// Void / zero-length undefined.
    Void,
}

/// The assignment-relevant properties of a datatype.
#[derive(Debug, Clone, Copy)]
pub struct DataTypeSpec {
    /// Typeclass.
    pub class: TypeClass,
    /// Aligned length in bytes (Java `getAlignedLength`).
    pub length: u32,
    /// Alignment in bytes (Java `getAlignment`).
    pub alignment: u32,
    /// True for `DataType.DEFAULT` (undefined) — never assigned.
    pub is_default: bool,
    /// True for zero-length types.
    pub zero_length: bool,
}

impl DataTypeSpec {
    /// A plain integer-ish type of the given byte length.
    pub fn int(length: u32) -> DataTypeSpec {
        DataTypeSpec {
            class: TypeClass::General,
            length,
            alignment: length.min(8),
            is_default: false,
            zero_length: false,
        }
    }

    /// A floating point type.
    pub fn float(length: u32) -> DataTypeSpec {
        DataTypeSpec {
            class: TypeClass::Float,
            length,
            alignment: length.min(8),
            is_default: false,
            zero_length: false,
        }
    }

    /// A pointer of the given byte length.
    pub fn ptr(length: u32) -> DataTypeSpec {
        DataTypeSpec {
            class: TypeClass::Ptr,
            length,
            alignment: length.min(8),
            is_default: false,
            zero_length: false,
        }
    }

    /// A struct of the given byte length and alignment 1.
    pub fn structure(length: u32) -> DataTypeSpec {
        DataTypeSpec {
            class: TypeClass::Struct,
            length,
            alignment: 1,
            is_default: false,
            zero_length: length == 0,
        }
    }

    /// Java `ParamEntry.getBasicTypeClass`.
    pub fn basic_type_class(&self) -> StorageClass {
        match self.class {
            TypeClass::Float => StorageClass::Float,
            TypeClass::Ptr => StorageClass::Ptr,
            _ => StorageClass::General,
        }
    }
}

/// The response code of an assignment attempt (Java `AssignAction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assign {
    /// Storage assigned.
    Success,
    /// Nothing in the resource list fits.
    Fail,
    /// The datatype is never assigned storage (undefined/default).
    NoAssignment,
    /// Hidden return pointer as first input parameter (Java HIDDENRET_PTRPARAM).
    HiddenRetPtrParam,
    /// Hidden return pointer in a special register (Java HIDDENRET_SPECIALREG).
    HiddenRetSpecialReg,
}

/// The result of assigning one parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamStorage {
    /// Space of the assigned storage.
    pub space: String,
    /// Byte offset in the space.
    pub offset: u64,
    /// Byte length of the assigned storage varnode: the length of the datatype actually
    /// assigned, after any rule-driven conversion (a pointer's length for converted types).
    pub len: u32,
    /// Join pieces when the assignment spans multiple varnodes.
    pub join_pieces: Vec<(u64, u32)>,
    /// True if the parameter is passed indirectly (convert-to-pointer rule).
    pub is_indirect: bool,
}

/// Assign storage for one parameter using the fallback algorithm, mirroring
/// `assignAddressFallback`. `status` is indexed by group: positive counts slots consumed,
/// -1 marks the group fully consumed.
pub fn assign_fallback(
    list: &ParamList,
    resource: StorageClass,
    dt: &DataTypeSpec,
    match_exact: bool,
    status: &mut [i32],
) -> (Assign, Option<ParamStorage>) {
    for entry in &list.entries {
        let grp = entry.group();
        if status[grp] < 0 {
            continue;
        }
        if resource != entry.storage_class {
            if match_exact || entry.storage_class != StorageClass::General {
                continue;
            }
        }
        let (newslot, storage) = addr_by_slot(entry, status[grp], dt);
        status[grp] = newslot;
        let Some(storage) = storage else {
            continue;
        };
        if entry.is_exclusion() {
            for g in &entry.groups {
                status[*g] = -1;
            }
        }
        return (Assign::Success, Some(storage));
    }
    (Assign::Fail, None)
}

/// Port of `ParamEntry.getAddrBySlot`. Returns the updated slot counter and, when the
/// type fits, the assigned storage.
fn addr_by_slot(
    entry: &crate::cspec::ParamEntry,
    slotnum: i32,
    dt: &DataTypeSpec,
) -> (i32, Option<ParamStorage>) {
    let sz = dt.length as i32;
    let type_align = dt.alignment as i32;
    let mut slotnum = slotnum;
    let minsize = entry.minsize as i32;
    if sz < minsize {
        return (slotnum, None);
    }
    let space_name = match &entry.address {
        EntryAddress::Simple(v) => v.space.clone(),
        EntryAddress::Join { .. } => "join".to_string(),
    };
    let base = match &entry.address {
        EntryAddress::Simple(v) => v.offset,
        EntryAddress::Join { .. } => 0,
    };
    let size = entry.size as i32;
    let alignment = entry.alignment as i32;
    let offset;
    let spaceused;
    if alignment == 0 {
        // Single-use entry.
        if slotnum != 0 {
            return (slotnum, None);
        }
        if sz > size {
            return (slotnum, None);
        }
        offset = base;
        spaceused = size as u64;
        // SMALLSIZE_FLOAT join behavior is not exercised by x86-64; handled when a
        // processor needs it.
    } else {
        if type_align > alignment {
            let tmp = (slotnum * alignment) % type_align;
            if tmp != 0 {
                slotnum += (type_align - tmp) / alignment;
            }
        }
        let mut slotsused = sz / alignment;
        if sz % alignment != 0 {
            slotsused += 1;
        }
        if slotnum + slotsused > entry.numslots as i32 {
            return (slotnum, None);
        }
        spaceused = (slotsused * alignment) as u64;
        let index = if entry.is_reverse_stack() {
            entry.numslots as i32 - slotnum - slotsused
        } else {
            slotnum
        };
        offset = base.wrapping_add((index * alignment) as u64);
        slotnum += slotsused;
    }
    // Big-endian entries right-justify odd sizes within their slot unless forced left.
    let justify_right = !entry.is_left_justified();
    let offset = if justify_right {
        offset.wrapping_add(spaceused.wrapping_sub(sz as u64))
    } else {
        offset
    };
    let join_pieces = match &entry.address {
        EntryAddress::Join { pieces, .. } => join_pieces_for(pieces, sz as u32, entry.is_big_endian()),
        EntryAddress::Simple(_) => Vec::new(),
    };
    (
        slotnum,
        Some(ParamStorage {
            space: space_name,
            offset,
            len: dt.length,
            join_pieces,
            is_indirect: false,
        }),
    )
}

/// Port of `getJoinPieces`: collect pieces in endian order until `sz` bytes are covered.
fn join_pieces_for(
    pieces: &[crate::cspec::VarnodeRef],
    sz: u32,
    big_endian: bool,
) -> Vec<(u64, u32)> {
    let mut remaining = sz as i64;
    let mut out: Vec<(u64, u32)> = Vec::new();
    if big_endian {
        for piece in pieces.iter() {
            if remaining <= 0 {
                break;
            }
            let take = (piece.size as i64).min(remaining);
            out.push((piece.offset, take as u32));
            remaining -= piece.size as i64;
        }
    } else {
        for piece in pieces.iter().rev() {
            if remaining <= 0 {
                break;
            }
            let take = (piece.size as i64).min(remaining);
            out.push((piece.offset, take as u32));
            remaining -= piece.size as i64;
        }
        out.reverse();
    }
    out
}

/// Assign storage for a datatype in a parameter list, applying model rules before the
/// fallback algorithm. Mirrors `ParamListStandard.assignAddress`.
///
/// `pointer_size` is the size a convert-to-pointer rule uses (the spec's pointer size).
pub fn assign_address(
    list: &ParamList,
    dt: &DataTypeSpec,
    status: &mut [i32],
    pointer_size: u32,
) -> (Assign, Option<ParamStorage>) {
    if dt.zero_length {
        if dt.class == TypeClass::Void {
            return (Assign::NoAssignment, None);
        }
        return (
            Assign::Success,
            Some(ParamStorage {
                space: "NO_ADDRESS".to_string(),
                offset: 0,
                len: 0,
                join_pieces: Vec::new(),
                is_indirect: false,
            }),
        );
    }
    if dt.is_default {
        return (Assign::NoAssignment, None);
    }
    for rule in &list.rules {
        if !rule_matches(rule, dt, pointer_size) {
            continue;
        }
        match rule.action {
            RuleAction::ConvertToPtr => {
                let ptrdt = DataTypeSpec::ptr(pointer_size);
                let (code, mut storage) = assign_address(list, &ptrdt, status, pointer_size);
                if let Some(s) = &mut storage {
                    s.is_indirect = true;
                }
                if code != Assign::Fail {
                    return (code, storage);
                }
            }
            RuleAction::HiddenReturn => {
                return (Assign::HiddenRetSpecialReg, None);
            }
            RuleAction::GotoOverflow | RuleAction::DontCare => {
                // Rare actions no exercised processor needs yet.
            }
        }
    }
    let store = dt.basic_type_class();
    assign_fallback(list, store, dt, false, status)
}

/// Does a model rule's datatype filter match the given datatype.
fn rule_matches(rule: &crate::cspec::ModelRule, dt: &DataTypeSpec, pointer_size: u32) -> bool {
    match rule.action {
        RuleAction::ConvertToPtr if rule.datatype.is_empty() => {
            // The implicit pointermax rule: matches anything larger than pointermax.
            dt.length > pointer_size
        }
        _ => {
            let type_matches = match rule.datatype.as_str() {
                "" => true,
                "struct" => dt.class == TypeClass::Struct,
                "union" => dt.class == TypeClass::Union,
                "float" => dt.class == TypeClass::Float,
                _ => false,
            };
            if !type_matches {
                return false;
            }
            if rule.sizes.is_empty() {
                return true;
            }
            rule.sizes.contains(&dt.length)
        }
    }
}

/// Assign storage for the return datatype in the output list, mirroring
/// `ParamListStandardOut.assignMap`: when the direct assignment fails or a hidden-return
/// rule fires, the datatype is converted to a pointer (of the spec's pointer size) and the
/// pointer is assigned in the output list instead.
pub fn assign_output(
    output_list: &ParamList,
    dt: &DataTypeSpec,
    status: &mut [i32],
    pointer_size: u32,
) -> (Assign, Option<ParamStorage>) {
    let (code, storage, _) = assign_output_full(output_list, dt, status, pointer_size);
    (code, storage)
}

/// Like [`assign_output`] but also reports whether the hidden-return conversion fired.
pub fn assign_output_full(
    output_list: &ParamList,
    dt: &DataTypeSpec,
    status: &mut [i32],
    pointer_size: u32,
) -> (Assign, Option<ParamStorage>, bool) {
    if dt.class == TypeClass::Void {
        return (Assign::Success, None, false);
    }
    let (code, storage) = assign_address(output_list, dt, status, pointer_size);
    let hidden = matches!(
        code,
        Assign::Fail | Assign::HiddenRetPtrParam | Assign::HiddenRetSpecialReg
    );
    if !hidden {
        return (code, storage, false);
    }
    // Convert to pointer-to-type and assign the pointer in the output list.
    let ptrdt = DataTypeSpec::ptr(pointer_size);
    let (_, storage2) = assign_address(output_list, &ptrdt, status, pointer_size);
    (Assign::Success, storage2, true)
}

/// The outcome of assigning a full prototype: return storage plus one entry per input
/// parameter, mirroring the engine's `getStorageLocations(program, dataTypes, ...)`
/// convention where element 0 of the type list is the return type.
pub fn assign_prototype(
    input_list: &ParamList,
    output_list: &ParamList,
    types: &[DataTypeSpec],
    pointer_size: u32,
) -> Vec<Option<ParamStorage>> {
    assign_prototype_auto(input_list, output_list, types, pointer_size, false)
}

/// Full prototype assignment mirroring `getStorageLocations(program, types, addAutoParams, _)`.
///
/// With `auto_params`, when the return type needs a hidden return pointer, the pointer is
/// inserted as an extra input parameter at position 0: it is assigned in the input list
/// before the real parameters (consuming their slots), and the result vector carries it as
/// element 1. (The `this`-pointer auto parameter of instance methods is prototype-driven
/// and not part of this port yet.)
pub fn assign_prototype_auto(
    input_list: &ParamList,
    output_list: &ParamList,
    types: &[DataTypeSpec],
    pointer_size: u32,
    auto_params: bool,
) -> Vec<Option<ParamStorage>> {
    assign_prototype_full(input_list, output_list, types, pointer_size, auto_params, false)
}

/// Like [`assign_prototype_auto`], with the model's `this`-pointer behavior explicit:
/// `has_this` mirrors prototypes with `hasThisPointer()` (`__thiscall`). With automatic
/// parameters the hidden return pointer (when needed) and then the `this` pointer are
/// inserted as extra input parameters ahead of the real ones, in that assignment order.
pub fn assign_prototype_full(
    input_list: &ParamList,
    output_list: &ParamList,
    types: &[DataTypeSpec],
    pointer_size: u32,
    auto_params: bool,
    has_this: bool,
) -> Vec<Option<ParamStorage>> {
    let mut input_status = vec![0i32; input_list.numgroup];
    let mut output_status = vec![0i32; output_list.numgroup];
    let mut res = Vec::new();
    if types.is_empty() {
        return res;
    }
    // Element 0 is the return datatype, assigned in the output list.
    let (code, storage, hidden) =
        assign_output_full(output_list, &types[0], &mut output_status, pointer_size);
    let _ = code;
    res.push(storage);
    // With automatic parameters a hidden return pointer is inserted as the first input
    // parameter and consumes input slots ahead of the real parameters; the `this` pointer
    // of instance methods follows it.
    let mut extras = 0usize;
    if auto_params && hidden {
        let ptrdt = DataTypeSpec::ptr(pointer_size);
        let (_, hstorage) = assign_address(input_list, &ptrdt, &mut input_status, pointer_size);
        res.push(hstorage);
        extras += 1;
    }
    if auto_params && has_this {
        let ptrdt = DataTypeSpec::ptr(pointer_size);
        let (_, tstorage) = assign_address(input_list, &ptrdt, &mut input_status, pointer_size);
        res.push(tstorage);
        extras += 1;
    }
    // The rest are input parameters in order. Java's assignMap does not continue after
    // the first FAIL or NO_ASSIGNMENT; remaining positions stay unassigned.
    for dt in &types[1..] {
        let (code, storage) = assign_address(input_list, dt, &mut input_status, pointer_size);
        if code != Assign::Success {
            break;
        }
        res.push(storage);
    }
    // Fill any unassigned positions with None. With auto parameters inserted the result is
    // longer than the type list by the number of inserted pointers.
    let want = types.len() + extras;
    while res.len() < want {
        res.push(None);
    }
    res
}
