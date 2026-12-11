//! One wrapped paragraph, led by an optional icon, with text from outside kept out of the icon column.

use super::wrap;
use crate::icons;
use crate::paint::paint;

/// Wrap one paragraph: the first line starts with the indent and an optional coloured marker, and
/// later lines line up under the text, not the marker. Colour is applied after wrapping. Takes the
/// text, the indent, the width, the marker (empty for none), its colour and whether colour is on.
/// Returns the lines, none for empty text.
pub fn block(text: &str, indent: usize, width: usize, marker: &str, colour: Option<&str>, on: bool) -> Vec<String> {
    let hang = indent + marker.chars().count();
    let mut lines = wrap(text, width, hang, Some(hang));
    let Some(first) = lines.first_mut() else { return lines };
    let lead = " ".repeat(indent) + &(if marker.is_empty() { String::new() } else { paint(marker, colour, on) });
    *first = lead + &first.chars().skip(hang).collect::<String>();
    if marker.is_empty() {
        *first = out_of_the_icon_column(first, indent);
    }
    for line in lines.iter_mut().skip(1) {
        *line = out_of_the_icon_column(line, hang);
    }
    lines
}

/// Move content that would begin with an icon out of the column an icon owns, so text from outside
/// never reads as the tool's own icon. One space is enough, and the text is unaltered.
fn out_of_the_icon_column(line: &str, column: usize) -> String {
    let split = line.char_indices().nth(column).map_or(line.len(), |(at, _)| at);
    let (before, rest) = line.split_at(split);
    if icons::ALL.iter().any(|icon| rest.starts_with(icon)) { format!("{before} {rest}") } else { line.to_string() }
}
