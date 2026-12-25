//! Finds code whose purpose is to destroy the user's files: a routine that recursively deletes the
//! home folder, or the filesystem root, told apart by whether it overwrites the files first.

mod home;
mod patterns;
mod walks;

use saw_utils::characters::is_word;
use saw_utils::patterns::PatternError;

use super::dropper::detect_dropper;
use home::{recursive_delete_of_home_name, targets_home, without_comment_lines};
use patterns::{DEADMAN, DESTRUCT_FLAG, DISABLED_VALUE, NAMED_IOC, OVERWRITE, RECURSIVE_DELETE_HOME, RMSYNC_RECURSIVE_HOME, ROOT_WIPE};
use walks::{walk_result_reaches_a_deleter, walks_home_and_deletes};
use saw_utils::patterns::compiled;

/// What the wipe detection found in a file: whether it overwrites before deleting, why it is a wipe,
/// and whether a disabled feature flag holds it back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WipeVerdict {
    pub secure: bool,
    pub reason: String,
    pub gated: bool,
}

/// Find a routine that recursively walks the home folder, or the filesystem root, and deletes what
/// it finds. Home, recursion and deletion must all hold; the amplifiers add to the reason and are
/// never required. Takes the text. Returns the verdict, or None, or why a search stopped.
pub fn detect_destructive(text: &str) -> Result<Option<WipeVerdict>, PatternError> {
    if text.is_empty() {
        return Ok(None);
    }
    let code = without_comment_lines(text)?;
    let root_wipe = compiled(&ROOT_WIPE)?.is_match(&code)?;
    let home_recursive_delete = any_targets_home(&code, &RECURSIVE_DELETE_HOME)?
        || any_targets_home(&code, &RMSYNC_RECURSIVE_HOME)?
        || recursive_delete_of_home_name(&code)?;
    let home_walk_delete = walks_home_and_deletes(&code)? || walk_result_reaches_a_deleter(&code)?;
    if !(home_recursive_delete || home_walk_delete || root_wipe) {
        return Ok(None);
    }
    let home = home_recursive_delete || home_walk_delete;
    let secure = compiled(&OVERWRITE)?.is_match(text)?;
    let place = if root_wipe && !home { "the filesystem root (/)" } else { "the user's home directory" };
    let destroys = if secure {
        "OVERWRITES-then-deletes files (secure wipe — data is unrecoverable)"
    } else {
        "DELETES files (recoverable — image the disk before use)"
    };
    let gated = has_disabled_flag(text)?;
    let head = if gated {
        format!(
            "contains a routine that recursively walks {place} and {destroys} — a self-destruct CAPABILITY currently GATED behind a disabled feature flag; \
             an attacker can flip it in the next publish with no other change (capability is durable, configuration is not — present but not currently \
             armed; do not dismiss as inactive)"
        )
    } else {
        format!("recursively walks {place} and {destroys}")
    };
    let mut reason = format!("destructive intent: {head}");
    let extra = amplifiers(text)?;
    if !extra.is_empty() {
        reason.push_str("; ");
        reason.push_str(&extra.join("; "));
    }
    Ok(Some(WipeVerdict { secure, reason, gated }))
}

/// Tell whether a self-destruct or wipe flag is turned off: a word holding a flag's name, followed
/// by a value that turns it off. Main asks this with one pattern, `\b\w*FLAG\w*\b` then the value,
/// which can only match a whole word; asking it of each word in turn gives the same answer in time
/// that grows with the text rather than with its square, so a long padded word cannot outlast the
/// search budget. Takes the text. Returns the answer, or why a search stopped.
fn has_disabled_flag(text: &str) -> Result<bool, PatternError> {
    let (flag, value) = (compiled(&DESTRUCT_FLAG)?, compiled(&DISABLED_VALUE)?);
    let mut word_start = None;
    for (at, ch) in text.char_indices().chain([(text.len(), ' ')]) {
        match (is_word(ch) && at < text.len(), word_start) {
            (true, None) => word_start = Some(at),
            (false, Some(start)) => {
                word_start = None;
                if flag.is_match(&text[start..at])? && value.match_at(text, at)?.is_some() {
                    return Ok(true);
                }
            }
            _ => {}
        }
    }
    Ok(false)
}

/// Tell whether any match of a pattern reaches home itself. Takes the text and the pattern. Returns
/// the answer, or why a search stopped.
fn any_targets_home(code: &str, pattern: &saw_utils::patterns::Compiled) -> Result<bool, PatternError> {
    for hit in compiled(pattern)?.matches_from(code, 0) {
        let hit = hit?;
        if targets_home(code, hit.start(), hit.end())? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Name what makes a wipe worse: a dead-man's switch on a token or account check, a known dropper's
/// name, and a dropper in the same file. Takes the text. Returns each, or why a search stopped.
fn amplifiers(text: &str) -> Result<Vec<&'static str>, PatternError> {
    let mut extra = Vec::new();
    if compiled(&DEADMAN)?.is_match(text)? {
        extra.push("armed on a GitHub-auth / token-revocation condition (dead-man's-switch)");
    }
    if compiled(&NAMED_IOC)?.is_match(text)? {
        extra.push("carries a known dropper");
    }
    if detect_dropper(text)?.is_some() {
        extra.push("co-located with a decode→execute dropper");
    }
    Ok(extra)
}
