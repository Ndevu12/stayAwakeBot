//! Finds code that runs a module or command it builds at run time: an executable `data:` module
//! import and a child-process runner reached through `require` with a decoded command, and, for the
//! cautious gate only, any non-literal import or built-up command.

use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError};

use super::comment_runs::CommentRun;
use super::flow::{DECODE, RUNNERS_BUT_EXEC};
use super::scrub::scrubbed;
use super::text_places::name_alternation;
use super::vocabulary::CP_RUNNERS;
use saw_utils::patterns::{Compiled, compiled};

/// An argument built by concatenation or interpolation.
const CONSTRUCTED_ARG: &str = concat!(
    "(?:",
    r#"[\"'][^\"'\n]{0,200}[\"']\s*\+"#,
    r"|[A-Za-z_$][\w$]*\s*\+",
    r"|`[^`\n]{0,200}`\s*\+",
    r"|`[^`\n]{0,200}\$\{",
    ")"
);

/// `import(` and the spaces after it, before any comments.
static IMPORT_CALL: Compiled = LazyLock::new(|| Pattern::ignoring_case(r"(?<![.\w$])import\s*\(\s*"));
/// `require(` and the spaces after it, before any comments.
static REQUIRE_CALL: Compiled = LazyLock::new(|| Pattern::ignoring_case(r"\brequire\s*\(\s*"));
/// After the comments: a non-relative template with interpolation, or anything that is not a
/// string, a template or a comment.
static BUILT_SPECIFIER: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(concat!(r"(?:", r"`(?!\./|\.\./)[^`\n]{0,200}\$\{", r#"|(?=[^\s])(?![\"'`]|/\*)"#, r")"))
});
/// A non-literal import: main's `_DYNAMIC_IMPORT`.
static DYNAMIC_IMPORT: CommentRun = CommentRun { head: &IMPORT_CALL, tail: &BUILT_SPECIFIER };
/// A runner called with a built-up command: the first arm of main's `_CONSTRUCTED_CP`.
static RUNNER_OF_BUILT_COMMAND: Compiled =
    LazyLock::new(|| Pattern::ignoring_case(&[r"(?<![.\w$])", RUNNERS_BUT_EXEC.as_str(), r"\s*\(\s*", CONSTRUCTED_ARG].concat()));
/// After the comments: a quoted module whose `exec` runs a built-up or decoded command.
static MODULE_EXEC_OF_BUILT_COMMAND: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(
        &[r#"[\"'][^\"'\n]{1,64}[\"']\s*\)\s*"#, r"(?:\?\s*)?\.\s*exec(?:Sync)?\s*\(\s*(?:", CONSTRUCTED_ARG, r"|", DECODE.as_str(), r")"].concat(),
    )
});
/// The second arm of main's `_CONSTRUCTED_CP`: `require` of a module whose `exec` runs a built-up
/// or decoded command.
static REQUIRED_EXEC_OF_BUILT_COMMAND: CommentRun = CommentRun { head: &REQUIRE_CALL, tail: &MODULE_EXEC_OF_BUILT_COMMAND };
/// After the comments: an executable base64 `data:` module.
static EXECUTABLE_DATA_URI: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(concat!(r#"['\"\x60]\s*data:"#, r#"[^'\"\x60\n]{0,80}?(?:java|ecma)script[^'\"\x60\n]{0,40}?;base64,"#))
});
/// An import of an executable `data:` module: main's `_DATA_URI_IMPORT`.
static DATA_URI_IMPORT: CommentRun = CommentRun { head: &IMPORT_CALL, tail: &EXECUTABLE_DATA_URI };
/// After the comments: the command-running module whose runner is called with a decoded command.
static RUNNER_MODULE_OF_DECODED_COMMAND: Compiled = LazyLock::new(|| {
    Pattern::ignoring_case(
        &[r#"['\"](?:node:)?(?:child_process|shelljs)['\"]\s*\)\s*"#, r"(?:\?\s*)?\.\s*", &name_alternation(&CP_RUNNERS), r"\s*\(\s*", DECODE.as_str()].concat(),
    )
});
/// A runner reached through `require` with a decoded command: main's `_REQUIRE_CP_DECODE`.
static REQUIRE_CP_DECODE: CommentRun = CommentRun { head: &REQUIRE_CALL, tail: &RUNNER_MODULE_OF_DECODED_COMMAND };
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
        if DATA_URI_IMPORT.is_match(&kept)? || REQUIRE_CP_DECODE.is_match(&kept)? {
            return Ok(true);
        }
    }
    if strict {
        let blanked = scrubbed(source, true);
        if DYNAMIC_IMPORT.is_match(&blanked)?
            || compiled(&RUNNER_OF_BUILT_COMMAND)?.is_match(&blanked)?
            || REQUIRED_EXEC_OF_BUILT_COMMAND.is_match(&blanked)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}
