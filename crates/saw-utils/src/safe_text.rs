//! Makes untrusted text safe to print on a plain-text line of a terminal or a CI log, as main's
//! `textsafe` does.

use std::path::MAIN_SEPARATOR;

use crate::characters::{is_control_or_line_separator, is_space};
use crate::encodings::surrogate_text::SurrogateText;

/// The most characters `plain` keeps when the caller names no limit, as main sets it.
pub const PLAIN_LIMIT: usize = 300;

/// The most characters `home_shown` keeps when the caller names no limit, as main sets it.
pub const SHOWN_PATH_LIMIT: usize = 4096;

/// Make text safe for a plain-text line, as main's `plain` does. Takes the text, lone surrogates
/// kept, and the most characters to keep. Returns it with each control character, line or paragraph
/// separator and lone surrogate written as a space, `##[` as `##(` and `::` as `: :`, white
/// space stripped from both ends, cut to the limit.
pub fn plain(text: &SurrogateText, limit: usize) -> String {
    let spaced: String = text
        .code_points()
        .into_iter()
        .map(|point| match char::from_u32(point) {
            Some(ch) if !is_control_or_line_separator(ch) => ch,
            _ => ' ',
        })
        .collect();
    let defanged = spaced.replace("##[", "##(").replace("::", ": :");
    defanged.trim_matches(is_space).chars().take(limit).collect()
}

/// Show a path with the home folder written as `~`, as main's `home_shown` does. Takes the path's
/// text, the home folder's text and the most characters to keep. Returns the path as `plain`
/// writes it, with a leading home folder written as `~`.
pub fn home_shown(path: &SurrogateText, home: &SurrogateText, limit: usize) -> String {
    let separator = u32::from(MAIN_SEPARATOR);
    let mut home = home.code_points();
    while home.last() == Some(&separator) {
        home.pop();
    }
    let shown = plain(path, limit);
    let shown_points: Vec<u32> = shown.chars().map(u32::from).collect();
    let under_home = shown_points.starts_with(&home) && shown_points.get(home.len()).is_none_or(|next| *next == separator);
    if under_home { format!("~{}", shown.chars().skip(home.len()).collect::<String>()) } else { shown }
}
