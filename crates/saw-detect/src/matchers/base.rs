//! What several matchers share: the evidence window around a match, a signature's file globs, the
//! content fingerprint checks, and reading a JSON-with-comments file.

use saw_platform::shell_pattern;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
use crate::matchers::content::{Corroborators, corroborated_whole};
use saw_utils::characters::is_word;

use saw_utils::jsonc::load_jsonc;
use saw_utils::patterns::{Pattern, PatternError};
use crate::matchers::{FilePath, MatcherError, Target};
use crate::signatures::Signature;

const EVIDENCE_WIDTH: usize = 80;
const LEAD_IN: usize = 12;

/// Cut the window of scanned text around a match. Takes the text and the match's start and end
/// in bytes. Returns the window, newlines written as spaces, cut at 80 characters with an
/// ellipsis.
pub fn evidence(text: &str, start: usize, end: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    let start = text[..start].chars().count();
    let end = text[..end].chars().count();
    let opens = lead_in_start(&chars, start);
    let closes = (end + EVIDENCE_WIDTH).min(chars.len()).max(opens);
    let snippet: String = chars[opens..closes].iter().map(|ch| if *ch == '\n' { ' ' } else { *ch }).collect();
    if snippet.chars().count() > EVIDENCE_WIDTH {
        format!("{}…", snippet.chars().take(EVIDENCE_WIDTH).collect::<String>())
    } else {
        snippet
    }
}

/// Find where an evidence window opens before a match. Takes the text's characters and the
/// match's start. Returns the first word start within the lead-in, or the match's own start.
fn lead_in_start(chars: &[char], start: usize) -> usize {
    let opens = start.saturating_sub(LEAD_IN);
    if opens == 0 || !(is_word(chars[opens - 1]) && chars.get(opens).copied().is_some_and(is_word)) {
        return opens;
    }
    (opens..start).find(|at| !is_word(chars[*at])).map_or(start, |at| at + 1)
}

/// Tell whether a name matches a shell pattern as main's `fnmatch` compares them on this system.
/// Takes the name and the pattern. Returns the answer.
pub fn name_matches(name: &str, pattern: &str) -> bool {
    if cfg!(windows) { shell_pattern::matches_windows(name, pattern) } else { shell_pattern::matches(name, pattern) }
}

/// Whether a path matches a shell pattern, a lone surrogate matching only itself.
pub fn path_matches(path: &SurrogateText, pattern: SurrogateStr<'_>) -> bool {
    if cfg!(windows) {
        let fold = |text: SurrogateStr<'_>| text.map_runs(|run| run.replace('/', "\\").to_lowercase());
        return shell_pattern::Pattern::of_code_points(&fold(pattern).code_points()).matches_code_points(&fold(path.view()).code_points());
    }
    shell_pattern::Pattern::of_code_points(&pattern.points().collect::<Vec<_>>()).matches_code_points(&path.code_points())
}

/// Tell whether a signature's `file_globs` let it apply to a file. Takes the relative path and the
/// signature. Returns the answer.
pub fn globs_ok(path: &str, signature: &Signature) -> bool {
    let globs: Vec<String> = match signature.get("file_globs") {
        None => return true,
        Some(globs) if !globs.is_truthy() => return true,
        Some(Value::List(items)) => items.iter().map(|item| item.display_text()).collect(),
        Some(Value::Text(text)) => text.chars().map(String::from).collect(),
        Some(Value::TextWithSurrogates(points)) => points.iter().filter_map(|point| char::from_u32(*point)).map(String::from).collect(),
        Some(_) => return false,
    };
    let base = path.rsplit('/').next().unwrap_or(path);
    globs.iter().any(|glob| name_matches(path, glob) || name_matches(base, glob))
}

/// Tells whether a path lies inside a folder of one of the given names.
pub fn in_folder_named(path: &str, names: &[String]) -> bool {
    let folders: Vec<&str> = path.split('/').collect();
    folders[..folders.len() - 1].iter().any(|folder| names.iter().any(|name| name == folder))
}

/// Which categories a content check compiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Categories {
    CodeLoaderOnly,
    Every,
}

/// A check of text against content fingerprints, returning the first that fires.
pub struct ContentCheck {
    patterns: Vec<(String, Pattern, Option<String>)>,
    corroborated: bool,
}

impl ContentCheck {
    /// Compile the content fingerprints. Takes the signatures, whether heuristic ones are left out,
    /// whether each is held to its declared corroborator, and which categories to compile. Returns
    /// the check, or why a pattern does not compile.
    pub fn new(signatures: &[Signature], confirmed_only: bool, corroborated: bool, categories: Categories) -> Result<ContentCheck, PatternError> {
        let mut patterns = Vec::new();
        for signature in signatures {
            if categories == Categories::CodeLoaderOnly && signature.text("category") != Some("code-loader") {
                continue;
            }
            if confirmed_only && signature.text("confidence") == Some("heuristic") {
                continue;
            }
            let Some(pattern) = signature.pattern()? else { continue };
            patterns.push((signature.id(), Pattern::ignoring_case(pattern)?, signature.non_empty_text("corroborate").map(String::from)));
        }
        Ok(ContentCheck { patterns, corroborated })
    }

    /// Check text and its newline-free form. Takes the text, which may hold lone surrogates, and the
    /// corroborators. Returns the id of the first fingerprint that fires or None, or why a search
    /// stopped.
    pub fn check(&self, text: SurrogateStr<'_>, corroborators: &Corroborators) -> Result<Option<String>, PatternError> {
        let flat = text.map_runs(|run| run.chars().filter(|ch| *ch != '\n' && *ch != '\r').collect());
        for (id, pattern, needs) in &self.patterns {
            if !(pattern.is_match_text(text)? || pattern.is_match_text(flat.view())?) {
                continue;
            }
            if self.corroborated
                && let Some(needs) = needs
                && !corroborated_whole(corroborators, needs, text)?
                && !corroborated_whole(corroborators, needs, flat.view())?
            {
                continue;
            }
            return Ok(Some(id.clone()));
        }
        Ok(None)
    }
}

/// Build the check over confirmed code-loader fingerprints. Takes the signatures. Returns the
/// check, or why a pattern does not compile.
pub fn build_confirmed_loader_check(signatures: &[Signature]) -> Result<ContentCheck, PatternError> {
    ContentCheck::new(signatures, true, false, Categories::CodeLoaderOnly)
}

/// Build the check over confirmed code-loader fingerprints, each held to its declared
/// corroborator. Takes the signatures. Returns the check, or why a pattern does not compile.
pub fn build_corroborated_loader_check(signatures: &[Signature]) -> Result<ContentCheck, PatternError> {
    ContentCheck::new(signatures, true, true, Categories::CodeLoaderOnly)
}

/// Build the check over code-loader fingerprints of every confidence. Takes the signatures. Returns
/// the check, or why a pattern does not compile.
pub fn build_any_loader_check(signatures: &[Signature]) -> Result<ContentCheck, PatternError> {
    ContentCheck::new(signatures, false, false, Categories::CodeLoaderOnly)
}

/// Build the check over confirmed fingerprints of every category. Takes the signatures and whether
/// only fingerprints that hold anywhere are kept, each then held to its corroborator. Returns the
/// check, or why a pattern does not compile.
pub fn build_any_payload_check(signatures: &[Signature], holding_anywhere: bool) -> Result<ContentCheck, PatternError> {
    let kept: Vec<Signature> =
        signatures.iter().filter(|signature| !holding_anywhere || !signature.get("file_globs").is_some_and(Value::is_truthy)).cloned().collect();
    ContentCheck::new(&kept, true, holding_anywhere, Categories::Every)
}

/// Read a JSON-with-comments file of the target. Takes the target and the path. Returns the value,
/// None for text that is not such a document, or the error main's reader raises.
pub fn load_file(target: &dyn Target, path: &FilePath) -> Result<Option<Value>, MatcherError> {
    load_jsonc(&target.read_text(path).unwrap_or_default()).map_err(|error| MatcherError::Unreadable { path: path.clone(), error: error.into() })
}
