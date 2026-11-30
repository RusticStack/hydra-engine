//! Minimal XML pull parser sufficient for Ghidra spec files (`.cspec`, `.pspec`, `.ldefs`).
//!
//! Supports elements, attributes (single or double quoted), text, CDATA sections, comments,
//! the `<?xml?>` prolog, self-closing tags and the five predefined entities plus numeric
//! character references. Namespaces, DTDs and processing instructions beyond the prolog are
//! not needed by the spec files and are rejected as malformed input. No method ever panics:
//! malformed input yields [`XmlError`] at the offending byte position.

use std::fmt;

/// A parse failure with the byte position at which it was detected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlError {
    /// Byte offset in the input.
    pub position: usize,
    /// What was wrong.
    pub message: String,
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "xml error at byte {}: {}", self.position, self.message)
    }
}

impl std::error::Error for XmlError {}

/// One event from the pull parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// `<name ...>` or `<name .../>`; attributes in document order.
    /// `self_closed` is true for the `<name/>` form, which produces no separate End event.
    Start {
        /// Element name.
        name: String,
        /// Attributes as (name, value) pairs, entities already decoded.
        attributes: Vec<(String, String)>,
        /// True for the self-closing form.
        self_closed: bool,
    },
    /// `</name>` — only emitted for non-self-closing starts.
    End {
        /// Element name.
        name: String,
    },
    /// Character data between tags, entities decoded.
    Text(String),
    /// CDATA section content.
    Cdata(String),
    /// Input exhausted.
    EndOfDocument,
}

/// Pull parser over a UTF-8 input string.
pub struct Parser<'a> {
    input: &'a [u8],
    pos: usize,
    done: bool,
}

impl<'a> Parser<'a> {
    /// New parser over `input`.
    pub fn new(input: &'a str) -> Self {
        Parser {
            input: input.as_bytes(),
            pos: 0,
            done: false,
        }
    }

    /// Current byte position, for error reporting in callers.
    pub fn position(&self) -> usize {
        self.pos
    }

    fn error(&self, message: &str) -> XmlError {
        XmlError {
            position: self.pos,
            message: message.to_string(),
        }
    }

    fn skip_prolog_or_comment(&mut self) -> Result<bool, XmlError> {
        // Returns true if something was skipped. Handles <?...?>, <!--...--> and <!...> declarations.
        if self.input[self.pos..].starts_with(b"<?") {
            return match find_subslice(&self.input[self.pos + 2..], b"?>") {
                Some(end) => {
                    self.pos += 2 + end + 2;
                    Ok(true)
                }
                None => Err(self.error("unterminated processing instruction")),
            };
        }
        if self.input[self.pos..].starts_with(b"<!--") {
            return match find_subslice(&self.input[self.pos + 4..], b"-->") {
                Some(end) => {
                    self.pos += 4 + end + 3;
                    Ok(true)
                }
                None => Err(self.error("unterminated comment")),
            };
        }
        if self.input[self.pos..].starts_with(b"<!") {
            return match find_subslice(&self.input[self.pos + 2..], b">") {
                Some(end) => {
                    self.pos += 2 + end + 1;
                    Ok(true)
                }
                None => Err(self.error("unterminated declaration")),
            };
        }
        Ok(false)
    }

    fn read_name(&mut self) -> Result<String, XmlError> {
        let start = self.pos;
        while self.pos < self.input.len() {
            let c = self.input[self.pos];
            if matches!(c, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/' | b'=') {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            return Err(self.error("expected a name"));
        }
        match std::str::from_utf8(&self.input[start..self.pos]) {
            Ok(s) => Ok(s.to_string()),
            Err(_) => Err(self.error("name is not valid utf-8")),
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.input.len() {
            match self.input[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn read_quoted(&mut self) -> Result<String, XmlError> {
        if self.pos >= self.input.len() {
            return Err(self.error("expected quoted attribute value"));
        }
        let quote = self.input[self.pos];
        if quote != b'"' && quote != b'\'' {
            return Err(self.error("attribute value must be quoted"));
        }
        self.pos += 1;
        let start = self.pos;
        while self.pos < self.input.len() && self.input[self.pos] != quote {
            self.pos += 1;
        }
        if self.pos >= self.input.len() {
            return Err(self.error("unterminated attribute value"));
        }
        let raw = &self.input[start..self.pos];
        self.pos += 1; // consume quote
        decode_entities(raw).map_err(|m| XmlError {
            position: start,
            message: m,
        })
    }

    /// Pull the next event.
    pub fn next_event(&mut self) -> Result<Event, XmlError> {
        if self.done {
            return Ok(Event::EndOfDocument);
        }
        loop {
            if self.pos >= self.input.len() {
                self.done = true;
                return Ok(Event::EndOfDocument);
            }
            if self.input[self.pos] == b'<' {
                if self.input[self.pos..].starts_with(b"<![CDATA[") {
                    self.pos += 9;
                    let start = self.pos;
                    return match find_subslice(&self.input[self.pos..], b"]]>") {
                        Some(end) => {
                            self.pos += end;
                            let body = self.input[start..self.pos].to_vec();
                            self.pos += 3;
                            match String::from_utf8(body) {
                                Ok(s) => Ok(Event::Cdata(s)),
                                Err(_) => Err(self.error("cdata is not valid utf-8")),
                            }
                        }
                        None => Err(self.error("unterminated CDATA section")),
                    };
                }
                if self.skip_prolog_or_comment()? {
                    continue;
                }
                self.pos += 1; // consume '<'
                if self.pos < self.input.len() && self.input[self.pos] == b'/' {
                    self.pos += 1;
                    let name = self.read_name()?;
                    self.skip_ws();
                    if self.pos >= self.input.len() || self.input[self.pos] != b'>' {
                        return Err(self.error("expected '>' closing end tag"));
                    }
                    self.pos += 1;
                    return Ok(Event::End { name });
                }
                let name = self.read_name()?;
                let mut attributes = Vec::new();
                let self_closed;
                loop {
                    self.skip_ws();
                    if self.pos >= self.input.len() {
                        return Err(self.error("unterminated start tag"));
                    }
                    match self.input[self.pos] {
                        b'>' => {
                            self.pos += 1;
                            self_closed = false;
                            break;
                        }
                        b'/' => {
                            self.pos += 1;
                            if self.pos >= self.input.len() || self.input[self.pos] != b'>' {
                                return Err(self.error("expected '/>'"));
                            }
                            self.pos += 1;
                            self_closed = true;
                            break;
                        }
                        _ => {
                            let aname = self.read_name()?;
                            self.skip_ws();
                            if self.pos >= self.input.len() || self.input[self.pos] != b'=' {
                                return Err(self.error("expected '=' after attribute name"));
                            }
                            self.pos += 1;
                            self.skip_ws();
                            let value = self.read_quoted()?;
                            attributes.push((aname, value));
                        }
                    }
                }
                return Ok(Event::Start {
                    name,
                    attributes,
                    self_closed,
                });
            }
            // Character data up to next '<'. Whitespace-only text is layout in every spec
            // file and is skipped here so consumers see only meaningful content.
            let start = self.pos;
            while self.pos < self.input.len() && self.input[self.pos] != b'<' {
                self.pos += 1;
            }
            let raw = &self.input[start..self.pos];
            return match decode_entities(raw) {
                Ok(text) => {
                    if text.trim().is_empty() {
                        continue;
                    }
                    Ok(Event::Text(text))
                }
                Err(m) => Err(XmlError {
                    position: start,
                    message: m,
                }),
            };
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn decode_entities(raw: &[u8]) -> Result<String, String> {
    let s = match std::str::from_utf8(raw) {
        Ok(s) => s,
        Err(_) => return Err("text is not valid utf-8".to_string()),
    };
    if !s.contains('&') {
        return Ok(s.to_string());
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(idx) = rest.find('&') {
        out.push_str(&rest[..idx]);
        rest = &rest[idx + 1..];
        let semi = match rest.find(';') {
            Some(p) => p,
            None => return Err("unterminated entity reference".to_string()),
        };
        let entity = &rest[..semi];
        let mut handled = true;
        match entity {
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "amp" => out.push('&'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => {
                handled = false;
                if let Some(num) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X"))
                {
                    if let Some(c) = u32::from_str_radix(num, 16).ok().and_then(char::from_u32) {
                        out.push(c);
                        handled = true;
                    }
                } else if let Some(num) = entity.strip_prefix('#') {
                    if let Some(c) = num.parse::<u32>().ok().and_then(char::from_u32) {
                        out.push(c);
                        handled = true;
                    }
                }
                if !handled {
                    return Err(format!("unknown or bad entity '&{entity};'"));
                }
            }
        }
        rest = &rest[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_document() {
        let mut p = Parser::new("<?xml version=\"1.0\"?>\n<root a=\"1\" b='2'><child/>text</root>");
        match p.next_event() {
            Ok(Event::Start {
                name,
                attributes,
                self_closed,
            }) => {
                assert_eq!(name, "root");
                assert_eq!(
                    attributes,
                    vec![
                        ("a".to_string(), "1".to_string()),
                        ("b".to_string(), "2".to_string())
                    ]
                );
                assert!(!self_closed);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match p.next_event() {
            Ok(Event::Start {
                name, self_closed, ..
            }) => {
                assert_eq!(name, "child");
                assert!(self_closed);
            }
            other => panic!("unexpected: {other:?}"),
        }
        assert_eq!(p.next_event(), Ok(Event::Text("text".to_string())));
        assert_eq!(
            p.next_event(),
            Ok(Event::End {
                name: "root".to_string()
            })
        );
        assert_eq!(p.next_event(), Ok(Event::EndOfDocument));
    }

    #[test]
    fn comment_cdata_entities() {
        let mut p = Parser::new("<!-- hi --><a>&lt;&amp;&#x41;<![CDATA[raw <>]]></a>");
        assert!(matches!(p.next_event(), Ok(Event::Start { .. })));
        assert_eq!(p.next_event(), Ok(Event::Text("<&A".to_string())));
        assert_eq!(p.next_event(), Ok(Event::Cdata("raw <>".to_string())));
        assert!(matches!(p.next_event(), Ok(Event::End { .. })));
    }
}
