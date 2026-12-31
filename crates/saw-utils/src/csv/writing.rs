//! Writes CSV records the reader beside it reads back: fields split by commas, and a field holding a
//! comma, a double quote or a line end quoted, its double quotes doubled. Every cell is written safe
//! for a spreadsheet, its control characters left out.

use crate::safe_text::without_control_characters;

/// Write one record and its `\r\n` line end, a lone empty field written as `""`.
pub fn record<S: AsRef<str>>(fields: &[S]) -> String {
    let mut line = if let [only] = fields
        && only.as_ref().is_empty()
    {
        "\"\"".to_string()
    } else {
        fields.iter().map(|field| quoted_when_needed(&spreadsheet_safe(&without_control_characters(field.as_ref())))).collect::<Vec<_>>().join(",")
    };
    line.push_str("\r\n");
    line
}

/// Give a cell a spreadsheet reads as text, a leading `=`, `+`, `-`, `@` or tab kept behind a `'`.
fn spreadsheet_safe(cell: &str) -> String {
    if cell.starts_with(['=', '+', '-', '@', '\t']) { format!("'{cell}") } else { cell.to_string() }
}

fn quoted_when_needed(field: &str) -> String {
    if field.contains([',', '"', '\r', '\n']) { format!("\"{}\"", field.replace('"', "\"\"")) } else { field.to_string() }
}
