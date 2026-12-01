//! Byte-offset to source-location utilities.
//!
//! `solang-parser` reports code locations as byte ranges. Humans (and
//! `ariadne`) work with line/column pairs and character offsets, so all
//! conversions live here.

use std::path::Path;

use solang_parser::diagnostics::Diagnostic;
use solang_parser::pt::Loc;

/// Extracts the byte range from a parser location.
pub fn loc_span(loc: Loc) -> Option<(usize, usize)> {
    match loc {
        Loc::File(_, start, end) => Some((start, end)),
        _ => None,
    }
}

/// `solang-parser` reserves the Solang-specific keyword `instance`, while real
/// Solidity code commonly uses it as an identifier. Replace reserved words with
/// equal-length identifiers before parsing; byte offsets, lines and columns stay
/// identical, and all references are renamed consistently.
///
/// The scanner is lexer-aware: comments and string literals (including `hex`
/// and `unicode` strings) are copied verbatim, so error messages, comments and
/// encoded payloads are never rewritten.
pub fn prepare_for_parser(source: &str) -> String {
    if !source.contains("instance") {
        return source.to_owned();
    }

    const RESERVED: &[(&[u8], &[u8])] = &[(b"instance", b"instanc_")];
    let bytes = source.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'/') {
            index = copy_line_comment(bytes, index, &mut output);
            continue;
        }
        if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
            index = copy_block_comment(bytes, index, &mut output);
            continue;
        }

        if let Some((prefix_len, quote)) = string_literal_start(bytes, index) {
            output.extend_from_slice(&bytes[index..index + prefix_len]);
            index = copy_string_literal(bytes, index + prefix_len, quote, &mut output);
            continue;
        }

        if is_identifier_start(bytes[index]) {
            let start = index;
            index += 1;
            while index < bytes.len() && is_identifier_continue(bytes[index]) {
                index += 1;
            }
            let identifier = &bytes[start..index];
            if let Some((_, replacement)) = RESERVED
                .iter()
                .find(|(reserved, _)| *reserved == identifier)
            {
                output.extend_from_slice(replacement);
            } else {
                output.extend_from_slice(identifier);
            }
            continue;
        }

        output.push(bytes[index]);
        index += 1;
    }

    String::from_utf8(output).expect("the parser shim preserves UTF-8 input")
}

fn copy_line_comment(bytes: &[u8], mut index: usize, output: &mut Vec<u8>) -> usize {
    while index < bytes.len() {
        let byte = bytes[index];
        output.push(byte);
        index += 1;
        if byte == b'\n' {
            break;
        }
    }
    index
}

fn copy_block_comment(bytes: &[u8], mut index: usize, output: &mut Vec<u8>) -> usize {
    output.extend_from_slice(b"/*");
    index += 2;
    while index < bytes.len() {
        if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
            output.extend_from_slice(b"*/");
            return index + 2;
        }
        output.push(bytes[index]);
        index += 1;
    }
    index
}

fn copy_string_literal(bytes: &[u8], mut index: usize, quote: u8, output: &mut Vec<u8>) -> usize {
    output.push(quote);
    index += 1;
    while index < bytes.len() {
        let byte = bytes[index];
        output.push(byte);
        index += 1;
        if byte == b'\\' {
            if let Some(escaped) = bytes.get(index) {
                output.push(*escaped);
                index += 1;
            }
            continue;
        }
        if byte == quote || byte == b'\n' {
            break;
        }
    }
    index
}

/// Returns the byte length of an optional string prefix and its quote byte.
fn string_literal_start(bytes: &[u8], index: usize) -> Option<(usize, u8)> {
    match bytes[index] {
        b'"' | b'\'' => return Some((0, bytes[index])),
        _ => {}
    }
    for prefix in [
        b"hex\"".as_slice(),
        b"hex'".as_slice(),
        b"unicode\"".as_slice(),
        b"unicode'".as_slice(),
    ] {
        if bytes[index..].starts_with(prefix) {
            return Some((prefix.len() - 1, *prefix.last().expect("prefix quote")));
        }
    }
    None
}

fn is_identifier_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || byte == b'$' || byte >= 0x80
}

fn is_identifier_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' || byte >= 0x80
}

/// Moves `byte` backwards to the nearest UTF-8 character boundary.
pub fn floor_boundary(source: &str, byte: usize) -> usize {
    let mut byte = byte.min(source.len());
    while !source.is_char_boundary(byte) {
        byte -= 1;
    }
    byte
}

/// Converts a byte offset into a 1-based line and 1-based character column.
pub fn line_column(source: &str, byte: usize) -> (usize, usize) {
    let byte = floor_boundary(source, byte);
    let before = &source[..byte];
    let line = before.bytes().filter(|b| *b == b'\n').count() + 1;
    let line_start = before.rfind('\n').map(|idx| idx + 1).unwrap_or(0);
    let column = source[line_start..byte].chars().count() + 1;
    (line, column)
}

/// Converts a byte offset into a character offset, as required by `ariadne`.
pub fn char_offset(source: &str, byte: usize) -> usize {
    source[..floor_boundary(source, byte)].chars().count()
}

/// Returns the byte range of a 1-based line (without its newline).
pub fn line_span(source: &str, line: usize) -> (usize, usize) {
    let line = line.max(1);
    let mut current = 1;
    let mut start = 0;

    for (offset, byte) in source.bytes().enumerate() {
        if current == line && byte == b'\n' {
            return (start, offset);
        }
        if byte == b'\n' {
            current += 1;
            start = offset + 1;
        }
    }

    (start, source.len())
}

/// Formats `solang-parser` diagnostics with line and column information.
pub fn format_diagnostics(path: &Path, source: &str, diagnostics: &[Diagnostic]) -> String {
    diagnostics
        .iter()
        .map(|diagnostic| {
            let (start, _) = loc_span(diagnostic.loc).unwrap_or((0, 0));
            let (line, column) = line_column(source, start);
            let mut message = format!(
                "  {}:{}:{}: {}: {}",
                path.display(),
                line,
                column,
                diagnostic.level,
                diagnostic.message
            );

            for note in &diagnostic.notes {
                let (note_start, _) = loc_span(note.loc).unwrap_or((0, 0));
                let (note_line, note_column) = line_column(source, note_start);
                message.push_str(&format!(
                    "\n    note at {}:{}: {}",
                    note_line, note_column, note.message
                ));
            }

            message
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::{char_offset, line_column, prepare_for_parser};

    #[test]
    fn line_and_column_are_one_based() {
        let source = "contract A {\n    uint256 x;\n}\n";
        let variable = source.find("uint256").expect("variable is present");
        assert_eq!(line_column(source, 0), (1, 1));
        assert_eq!(line_column(source, variable), (2, 5));
    }

    #[test]
    fn unicode_columns_count_characters() {
        let source = "// привет\ncontract Test {}";
        let contract = source.find("contract").expect("contract is present");
        assert_eq!(line_column(source, contract), (2, 1));
        assert_eq!(char_offset(source, contract), 10);
    }

    #[test]
    fn parser_shim_renames_instance_without_changing_offsets() {
        let source =
            "function f(address instance) returns (address instance) { instance = instance; }";
        let prepared = prepare_for_parser(source);
        assert_eq!(prepared.len(), source.len());
        assert!(prepared.contains("instanc_"));
        assert!(!prepared.contains(" instance "));
        assert_eq!(line_column(&prepared, 0), line_column(source, 0));
    }

    #[test]
    fn parser_shim_skips_comments_and_string_literals() {
        let source = r#"// instance in a comment
/* instance in a block comment */
contract A {
    string a = "instance";
    string b = 'instance';
    string c = hex"696e7374616e6365";
    string d = unicode"instance";
    string e = "escaped \" instance";
    address instance;
    function f(address instance_) external { instance = instance; }
}"#;
        let prepared = prepare_for_parser(source);
        assert_eq!(prepared.len(), source.len());
        assert!(prepared.contains("// instance in a comment"));
        assert!(prepared.contains("/* instance in a block comment */"));
        assert!(prepared.contains("\"instance\""));
        assert!(prepared.contains("'instance'"));
        assert!(prepared.contains("hex\"696e7374616e6365\""));
        assert!(prepared.contains("unicode\"instance\""));
        assert!(prepared.contains("escaped \\\" instance"));
        assert!(prepared.contains("address instanc_;"));
        assert!(prepared.contains("instanc_ = instanc_;"));
        assert!(!prepared.contains("address instance;"));
    }

    #[test]
    fn parser_shim_respects_identifier_boundaries() {
        let source = "uint256 myinstance; uint256 instanceX; uint256 instance;";
        assert_eq!(
            prepare_for_parser(source),
            "uint256 myinstance; uint256 instanceX; uint256 instanc_;"
        );
    }
}
