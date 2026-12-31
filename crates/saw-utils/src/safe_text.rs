//! Makes untrusted text safe to show, as main's `textsafe` does: on a plain-text line of a terminal or
//! a CI log, and inside a Markdown code span or table cell.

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

/// Write a text on one line, its control characters and line separators as spaces.
pub fn on_one_line(text: &SurrogateText) -> SurrogateText {
    let held_back = |point: u32| char::from_u32(point).is_some_and(is_control_or_line_separator);
    SurrogateText::from_code_points(text.code_points().into_iter().map(|point| if held_back(point) { u32::from(' ') } else { point }).collect())
}

/// Show untrusted text between backticks on a terminal line, like main's `quoted`. Takes the text
/// and the most characters to keep. Returns it as `plain` writes it, between backticks.
pub fn quoted(text: &SurrogateText, limit: usize) -> String {
    format!("`{}`", plain(text, limit))
}

/// Make text safe inside a Markdown code span, as main's `sanitize` does. Takes the text and the most
/// characters to keep. Returns it with each control character, line or paragraph separator and lone
/// surrogate replaced by a space, each backtick replaced by `ʼ`, cut to the limit.
pub fn sanitized(text: &SurrogateText, limit: usize) -> String {
    text.code_points()
        .into_iter()
        .map(|point| match char::from_u32(point) {
            Some('`') => 'ʼ',
            Some(ch) if !is_control_or_line_separator(ch) => ch,
            _ => ' ',
        })
        .take(limit)
        .collect()
}

/// Show untrusted text as Markdown inline code, as main's `code` does. Takes the text and the most
/// characters to keep. Returns it in a code span.
pub fn code(text: &SurrogateText, limit: usize) -> String {
    format!("`{}`", sanitized(text, limit))
}

/// Show untrusted text as inline code in a Markdown table cell, where `|` would end the cell, as
/// main's `table_cell` does. Takes the text and the most characters to keep. Returns it.
pub fn table_cell(text: &SurrogateText, limit: usize) -> String {
    code(text, limit).replace('|', "\\|")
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

/// Write untrusted text for HTML content or a quoted attribute, its control characters left out and
/// `&`, `<`, `>`, `"` and `'` as character references.
pub fn html(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in without_control_characters(text).chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

/// Give a text without its C0 and C1 controls but tab, DEL, bidi and invisible formatting controls,
/// and line and paragraph separators.
pub fn without_control_characters(text: &str) -> String {
    text.chars().filter(|ch| *ch == '\t' || !is_control_or_line_separator(*ch)).collect()
}
