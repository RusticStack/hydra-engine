//! Language definitions (`.ldefs`) parsing: the map from a language id
//! (`x86:LE:64:default`) to its sla file, processor spec, endianness and compiler spec
//! files. Mirrors what Java's `LanguageDefinition` exposes for spec resolution.

use crate::cspec::{err, Element, SpecError};

/// One `<compiler>` entry inside a language definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompilerEntry {
    /// Display name (`Visual Studio`, `gcc`, ...).
    pub name: String,
    /// The `.cspec` file name relative to the language directory.
    pub spec: String,
    /// The compiler spec id (`windows`, `gcc`, ...) as stored in program databases.
    pub id: String,
}

/// One `<language>` definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanguageDef {
    /// The language id, e.g. `x86:LE:64:default`.
    pub id: String,
    /// Processor family name.
    pub processor: String,
    /// True if little endian (the `endian` attribute is `little` or `big`).
    pub little_endian: bool,
    /// Address size in bits (16/32/64).
    pub size: u32,
    /// Variant string (`default`, `Systemz`, ...).
    pub variant: String,
    /// The compiled sleigh file name.
    pub slafile: String,
    /// The processor spec file name.
    pub processorspec: String,
    /// Compiler specs available for this language.
    pub compilers: Vec<CompilerEntry>,
    /// The description text.
    pub description: String,
}

impl LanguageDef {
    /// Look up a compiler entry by its id.
    pub fn compiler(&self, id: &str) -> Option<&CompilerEntry> {
        self.compilers.iter().find(|c| c.id == id)
    }
}

/// Parse a `.ldefs` document into its language definitions.
pub fn parse_ldefs(input: &str) -> Result<Vec<LanguageDef>, SpecError> {
    let root = Element::parse_document(input)?;
    if root.name != "language_definitions" {
        return Err(err(format!(
            "root element is <{}>, not <language_definitions>",
            root.name
        )));
    }
    let mut out = Vec::new();
    for child in root.children_named("language") {
        let id = child
            .attr("id")
            .ok_or_else(|| err("<language> misses its id"))?
            .to_string();
        let endian = child.attr("endian").unwrap_or("little");
        let little_endian = match endian {
            "little" => true,
            "big" => false,
            other => return Err(err(format!("bad endian value {other:?}"))),
        };
        let size = child
            .attr("size")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let mut compilers = Vec::new();
        let mut description = String::new();
        for sub in &child.children {
            match sub.name.as_str() {
                "compiler" => {
                    compilers.push(CompilerEntry {
                        name: sub.attr("name").unwrap_or_default().to_string(),
                        spec: sub.attr("spec").unwrap_or_default().to_string(),
                        id: sub.attr("id").unwrap_or_default().to_string(),
                    });
                }
                "description" => description = sub.text.trim().to_string(),
                _ => {}
            }
        }
        out.push(LanguageDef {
            id,
            processor: child.attr("processor").unwrap_or_default().to_string(),
            little_endian,
            size,
            variant: child.attr("variant").unwrap_or_default().to_string(),
            slafile: child.attr("slafile").unwrap_or_default().to_string(),
            processorspec: child.attr("processorspec").unwrap_or_default().to_string(),
            compilers,
            description,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn x86_ldefs_parses() {
        let text = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../../Processors/x86/data/languages/x86.ldefs"),
        )
        .unwrap();
        let defs = parse_ldefs(&text).unwrap();
        let x64 = defs
            .iter()
            .find(|d| d.id == "x86:LE:64:default")
            .expect("x86-64 default missing");
        assert!(x64.little_endian);
        assert_eq!(x64.size, 64);
        assert_eq!(x64.slafile, "x86-64.sla");
        let win = x64.compiler("windows").expect("windows compiler missing");
        assert_eq!(win.spec, "x86-64-win.cspec");
        assert!(x64.compiler("gcc").is_some());
    }
}
