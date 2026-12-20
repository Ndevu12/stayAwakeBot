//! Matches a file whose first bytes are not the format its name claims, and tells an SVG image
//! that runs nothing apart from one that does.

use std::sync::LazyLock;

use crate::extensions::{BINARY_MAGIC, FONT_MAGIC};
use crate::matchers::base::globs_ok;
use crate::matchers::{FilePath, MatchedFinding, Target};
use saw_utils::patterns::{Pattern, PatternError};
use crate::signatures::Signature;

use super::{HeuristicMatcher, emit};
use saw_utils::patterns::compiled;

const MAGIC_READ: usize = 512;
const SVG_CAP: usize = 1_000_000;
const JS_TOKENS: [&[u8]; 5] = [b"function", b"var ", b"=>", b"require", b"global"];

static SVG_START: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(r"<\?xml\b|<!DOCTYPE[ \t\r\n]{1,20}svg\b|<svg\b"));
static SVG_END: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(r"</svg[ \t\r\n]{0,20}>[ \t\r\n]{0,200}$"));
static SVG_RUNS_SOMETHING: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(r"<script|javascript:"));
static REMOTE_FETCH_INTO_INTERPRETER: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::ignoring_case(r"\b(?:curl|wget)\b[^|]{0,2048}\|\s*(?:sh|bash|node|bun|bunx|deno)\b"));

/// Write bytes as main writes a bytes value. Takes the bytes. Returns the quoted text.
fn bytes_repr(bytes: &[u8]) -> String {
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') { b'"' } else { b'\'' };
    let mut written = format!("b{}", quote as char);
    for byte in bytes {
        match *byte {
            b'\\' => written.push_str("\\\\"),
            b'\t' => written.push_str("\\t"),
            b'\n' => written.push_str("\\n"),
            b'\r' => written.push_str("\\r"),
            byte if byte == quote => {
                written.push('\\');
                written.push(byte as char);
            }
            byte if (0x20..0x7f).contains(&byte) => written.push(byte as char),
            byte => written.push_str(&format!("\\x{byte:02x}")),
        }
    }
    written.push(quote as char);
    written
}

impl HeuristicMatcher {
    pub(super) fn magic_byte_masquerade(&self, target: &dyn Target, path: &FilePath, signature: &Signature, svg_image: Option<&Signature>) -> Result<Option<MatchedFinding>, PatternError> {
        let ext = if path.shown().contains('.') { format!(".{}", path.shown().rsplit('.').next().unwrap_or_default().to_lowercase()) } else { String::new() };
        let (offset, magic) = FONT_MAGIC
            .iter()
            .chain(BINARY_MAGIC.iter())
            .find(|(known, _, _)| *known == ext)
            .map_or((0, &b""[..]), |(_, offset, magic)| (*offset, *magic));
        let Some(raw) = target.read_bytes(path, Some(MAGIC_READ)).filter(|raw| !raw.is_empty()) else { return Ok(None) };
        let head = raw.get(offset..(offset + magic.len()).min(raw.len())).unwrap_or_default();
        if magic.is_empty() || head == magic {
            return Ok(None);
        }
        let texty = raw.iter().take(256).filter(|byte| (9..=126).contains(*byte)).count() > 200;
        let has_js = JS_TOKENS.iter().any(|token| contains(&raw, token));
        if !(texty || has_js) {
            return Ok(None);
        }
        if let Some(svg_image) = svg_image
            && globs_ok(path.shown(), svg_image)
            && an_svg_image(target, path)?
        {
            return Ok(Some(emit(svg_image, path, format!("{ext} holding an SVG image"), None)));
        }
        Ok(Some(emit(signature, path, format!("{ext} without {} magic; content is text/JS", bytes_repr(magic)), None)))
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|window| window == needle)
}

/// Tell whether a file is, from its first byte to its last, an SVG document that runs nothing.
/// Takes the target and the path. Returns the answer, or why a pattern does not compile.
fn an_svg_image(target: &dyn Target, path: &FilePath) -> Result<bool, PatternError> {
    let Some(raw) = target.read_bytes(path, Some(SVG_CAP + 1)) else { return Ok(false) };
    if raw.is_empty() || raw.len() > SVG_CAP || JS_TOKENS.iter().any(|token| contains(&raw, token)) {
        return Ok(false);
    }
    let decoded = String::from_utf8_lossy(&raw);
    let text = decoded.trim_start_matches(['\u{feff}', ' ', '\t', '\r', '\n']);
    Ok(compiled(&SVG_START)?.match_at(text, 0)?.is_some()
        && compiled(&SVG_END)?.is_match(text)?
        && !compiled(&SVG_RUNS_SOMETHING)?.is_match(text)?
        && !compiled(&REMOTE_FETCH_INTO_INTERPRETER)?.is_match(text)?)
}
