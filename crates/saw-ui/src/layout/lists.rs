//! Numbered and bulleted lists, each item a wrapped paragraph.

use super::block;
use crate::icons;

/// Write a numbered list (`1. `, right-aligned so the dots line up) or a bulleted one (`• `), each
/// item wrapped with its later lines under its text. Takes the items, whether numbered, the indent,
/// the width, the first number, the marker's colour and whether colour is on. Returns the lines.
pub fn marked_list(items: &[&str], ordered: bool, indent: usize, width: usize, start: i64, colour: Option<&str>, on: bool) -> Vec<String> {
    let last = start + i64::try_from(items.len()).unwrap_or(i64::MAX) - 1;
    let number_width = if items.is_empty() { 1 } else { last.to_string().chars().count() };
    let mut out = Vec::new();
    for (n, item) in (start..).zip(items) {
        let marker = if ordered { format!("{n:>number_width$}. ") } else { format!("{} ", icons::INFO) };
        out.extend(block(item, indent, width, &marker, colour, on));
    }
    out
}
