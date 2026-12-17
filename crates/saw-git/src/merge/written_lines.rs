//! Finds the lines a conflict resolution wrote itself: lines in none of its conflict's versions, base, ours or theirs.

use std::collections::BTreeSet;

use crate::history::reads::AddedHunk;
use crate::merge::first_chars;

/// How the reason of a conflicted path whose resolution wrote lines of its own starts.
pub const RESOLUTION_WROTE_PREFIX: &str = "conflict resolution wrote";

/// The most characters of a written line a reason shows.
const MOST_CHARS_SHOWN: usize = 80;

/// The most new pieces of text a reason lists.
const MOST_TEXT_LISTED: usize = 5;

/// The texts one conflicted path is judged by.
pub struct ConflictTexts<'a> {
    /// The file git's own merge wrote with each conflict between its marks, or the first parent's file when the conflicts are unknown.
    pub marked: &'a str,
    /// The versions of the whole file, ours, base and theirs, or every parent's file when the conflicts are unknown.
    pub versions: Vec<&'a str>,
    /// Git's merge of the versions with each conflict's base lines, None when it could not be read.
    pub with_base: Option<&'a str>,
    /// Whether the whole file is one conflict: a side has no file, a side is binary, or the conflicts are unknown.
    pub whole_file: bool,
    /// The parents' whole files: a line either holds anywhere is not one the resolution wrote.
    pub sides: Vec<&'a str>,
}

/// One conflict: its versions' lines, ignoring whitespace, and the pieces of text they hold.
struct Conflict {
    lines: BTreeSet<String>,
    texts: BTreeSet<String>,
}

/// What a resolution wrote, strongest first.
enum Written {
    OutsideEveryConflict(String),
    NewText(Vec<String>),
    Recombined(String),
}

/// Drop every whitespace character from a line.
fn without_space(line: &str) -> String {
    line.chars().filter(|ch| !ch.is_whitespace()).collect()
}

/// Tell whether a character continues a name.
fn in_name(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '$'
}

/// Split text into its pieces: quoted strings, numbers and names.
fn pieces(text: &str) -> BTreeSet<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut found = BTreeSet::new();
    let mut at = 0;
    while at < chars.len() {
        let ch = chars[at];
        let end = if matches!(ch, '"' | '\'' | '`') {
            let mut next = at + 1;
            while next < chars.len() && chars[next] != ch && chars[next] != '\n' {
                next += if chars[next] == '\\' && ch != '`' { 2 } else { 1 };
            }
            (next < chars.len() && chars[next] == ch).then_some(next + 1)
        } else if ch.is_ascii_digit() && (at == 0 || !(chars[at - 1].is_alphanumeric() || chars[at - 1] == '_')) {
            let run = chars[at..].iter().position(|ch| !(ch.is_alphanumeric() || *ch == '_' || *ch == '.')).map_or(chars.len(), |length| at + length);
            Some(run - chars[at..run].iter().rev().take_while(|ch| **ch == '.').count())
        } else if ch.is_ascii_alphabetic() || ch == '_' || ch == '$' {
            Some(chars[at..].iter().position(|ch| !in_name(*ch)).map_or(chars.len(), |length| at + length))
        } else {
            None
        };
        match end {
            Some(end) => {
                found.insert(chars[at..end].iter().collect());
                at = end;
            }
            None => at += 1,
        }
    }
    found
}

/// Split a marked file into its lines, each with the conflict it belongs to, and each conflict's ours, base and theirs lines.
fn conflicts_in(marked: &str) -> (Vec<Option<usize>>, Vec<[Vec<&str>; 3]>) {
    let mut owners = Vec::new();
    let mut conflicts: Vec<[Vec<&str>; 3]> = Vec::new();
    let mut side: Option<usize> = None;
    for line in marked.lines() {
        match side {
            None if line.starts_with("<<<<<<< ") => {
                conflicts.push([Vec::new(), Vec::new(), Vec::new()]);
                side = Some(0);
            }
            Some(0) if line.starts_with("||||||| ") => side = Some(1),
            Some(0 | 1) if line == "=======" => side = Some(2),
            Some(2) if line.starts_with(">>>>>>> ") => {
                owners.push(Some(conflicts.len() - 1));
                side = None;
                continue;
            }
            Some(at) => conflicts.last_mut().map(|conflict| conflict[at].push(line)).unwrap_or_default(),
            None => {}
        }
        owners.push(side.map(|_| conflicts.len() - 1));
    }
    (owners, conflicts)
}

/// Name the strongest reason a conflicted path's resolution wrote lines of its own, from the hunks it adds to the marked file.
pub fn resolution_reason(texts: &ConflictTexts<'_>, hunks: &[AddedHunk]) -> Option<String> {
    let conflict = |lines: Vec<&str>| Conflict { lines: lines.iter().map(|line| without_space(line)).collect(), texts: pieces(&lines.join("\n")) };
    let (owners, conflicts) = if texts.whole_file {
        let lines: Vec<&str> = texts.versions.iter().flat_map(|version| version.lines()).collect();
        (vec![Some(0); texts.marked.lines().count()], vec![conflict(lines)])
    } else {
        let base_lines: Vec<&str> = texts.with_base.map(conflicts_in).map(|(_, found)| found.into_iter().flat_map(|[_, base, _]| base).collect()).unwrap_or_default();
        let (owners, found) = conflicts_in(texts.marked);
        (owners, found.into_iter().map(|[ours, _, theirs]| conflict(ours.into_iter().chain(base_lines.iter().copied()).chain(theirs).collect())).collect())
    };
    let held_by_a_side: BTreeSet<String> = texts.sides.iter().flat_map(|side| side.lines()).map(without_space).collect();
    let mut strongest: Option<Written> = None;
    for hunk in hunks {
        let near = hunk.old_start.saturating_sub(1)..(hunk.old_end + 1).min(owners.len());
        let owner = owners.get(near).and_then(|near| near.iter().flatten().next().copied()).or(texts.whole_file.then_some(0));
        for line in hunk.lines.iter().filter(|line| !line.trim().is_empty()) {
            let bare = without_space(line);
            if held_by_a_side.contains(&bare) {
                continue;
            }
            let shown = first_chars(line.trim(), MOST_CHARS_SHOWN).to_string();
            let written = match owner {
                None if conflicts.iter().any(|conflict| conflict.lines.contains(&bare)) => continue,
                None => Written::OutsideEveryConflict(shown),
                Some(at) if conflicts[at].lines.contains(&bare) => continue,
                Some(at) => {
                    let new: Vec<String> = pieces(line).difference(&conflicts[at].texts).cloned().collect();
                    if new.is_empty() { Written::Recombined(shown) } else { Written::NewText(new) }
                }
            };
            let rank = |written: &Written| match written {
                Written::OutsideEveryConflict(_) => 0,
                Written::NewText(_) => 1,
                Written::Recombined(_) => 2,
            };
            if strongest.as_ref().is_none_or(|known| rank(&written) < rank(known)) {
                strongest = Some(written);
            }
        }
    }
    strongest.map(|written| match written {
        Written::OutsideEveryConflict(line) => format!("{RESOLUTION_WROTE_PREFIX} a line outside every conflict, where git merged cleanly: {line}"),
        Written::NewText(new) => {
            let more = new.len().saturating_sub(MOST_TEXT_LISTED);
            let tail = if more > 0 { format!(" and {more} more") } else { String::new() };
            format!("{RESOLUTION_WROTE_PREFIX} text no version of the conflict holds: {}{tail}", new[..new.len().min(MOST_TEXT_LISTED)].join(", "))
        }
        Written::Recombined(line) => format!("{RESOLUTION_WROTE_PREFIX} a line no version of the conflict holds: {line}"),
    })
}
