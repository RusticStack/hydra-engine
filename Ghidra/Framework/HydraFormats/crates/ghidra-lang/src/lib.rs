//! Compiler spec (`.cspec`), processor spec (`.pspec`) and language definition (`.ldefs`)
//! reading, plus parameter storage assignment following the semantics of the Java
//! `ghidra.program.model.lang` package.
//!
//! The crate is written against the Java oracle: every structure here has a byte-level
//! differential test comparing what this crate computes with what the Java engine reports
//! for the same inputs (see the crate's `oracle/` harness in HydraFormats).

pub mod assign;
pub mod cspec;
pub mod ldefs;
pub mod pspec;
pub mod xml;
