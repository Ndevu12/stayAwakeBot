//! Finds code that runs a module or command it builds at run time: an executable `data:` module
//! import and a child-process runner reached through `require` with a decoded command, and, for the
//! cautious gate only, any non-literal import or built-up command.

use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError};

use super::flow::{DECODE, RUNNERS_BUT_EXEC};
use super::scrub::scrubbed;
use super::text_places::{Compiled, compiled, name_alternation};
use super::vocabulary::CP_RUNNERS;

/// An argument built by concatenation or interpolation.
const CONSTRUCTED_ARG: &str = concat!(
    "(?:",
    r#"[\"'][^\"'\n]{0,200}[\"']\s*\+"#,
    r"|[A-Za-z_$][\w$]*\s*\+",
    r"|`[^`\n]{0,200}`\s*\+",
    r"|`[^`\n]{0,200}\$\{",
    ")"
);

static DYNAMIC_IMPORT: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(concat!(
        r"(?<![.\w$])import\s*\(\s*(?:/\*[\s\S]{0,200}?\*/\s*)*(?:",
        r"`(?!\./|\.\./)[^`\n]{0,200}\$\{",
        r#"|(?=[^\s])(?![\"'`]|/\*)"#,
        r")"
    ))
});
static CONSTRUCTED_CP: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(
        &[
            r"(?<![.\w$])",
            RUNNERS_BUT_EXEC.as_str(),
            r"\s*\(\s*",
            CONSTRUCTED_ARG,
            r#"|\brequire\s*\(\s*(?:/\*[\s\S]{0,200}?\*/\s*)*[\"'][^\"'\n]{1,64}[\"']\s*\)\s*"#,
            r"(?:\?\s*)?\.\s*exec(?:Sync)?\s*\(\s*(?:",
            CONSTRUCTED_ARG,
            r"|",
            DECODE.as_str(),
            r")",
        ]
        .concat(),
    )
});
static DATA_URI_IMPORT: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(concat!(
        r#"(?<![.\w$])import\s*\(\s*(?:/\*[\s\S]{0,200}?\*/\s*)*['\"\x60]\s*data:"#,
        r#"[^'\"\x60\n]{0,80}?(?:java|ecma)script[^'\"\x60\n]{0,40}?;base64,"#
    ))
});
static REQUIRE_CP_DECODE: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(
        &[
            r#"\brequire\s*\(\s*(?:/\*[\s\S]{0,200}?\*/\s*)*['\"](?:node:)?(?:child_process|shelljs)['\"]\s*\)\s*"#,
            r"(?:\?\s*)?\.\s*",
            &name_alternation(&CP_RUNNERS),
            r"\s*\(\s*",
            DECODE.as_str(),
        ]
        .concat(),
    )
});
/// The literals one of the two tight forms always holds.
static TIGHT_ANCHORS: Compiled = LazyLock::new(|| Pattern::ignoring_case("data:|child_process|shelljs"));

/// Tell whether source builds a module or command at run time and runs it. Always: an executable
/// `data:` module import, or a runner reached through `require` with a decoded command, matched
/// with only comments blanked since the tell lives in a string. When strict, for the gate that asks
/// whether kept code is safe to clean on its own: also any non-literal import or built-up command,
/// matched with strings blanked too. Takes the source and whether the check is strict. Returns the
/// answer, or why a search stopped.
pub fn has_corroborated_dynamic_exec(source: &str, strict: bool) -> Result<bool, PatternError> {
    if compiled(&TIGHT_ANCHORS)?.is_match(source)? {
        let kept = scrubbed(source, false);
        if compiled(&DATA_URI_IMPORT)?.is_match(&kept)? || compiled(&REQUIRE_CP_DECODE)?.is_match(&kept)? {
            return Ok(true);
        }
    }
    if strict {
        let blanked = scrubbed(source, true);
        if compiled(&DYNAMIC_IMPORT)?.is_match(&blanked)? || compiled(&CONSTRUCTED_CP)?.is_match(&blanked)? {
            return Ok(true);
        }
    }
    Ok(false)
}
