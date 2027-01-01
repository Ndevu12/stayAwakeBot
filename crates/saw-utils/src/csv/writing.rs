//! Writes CSV records the reader beside it reads back, a field holding a comma, quote or line end
//! quoted, and every cell safe for a spreadsheet, its control characters left out.

use crate::safe_text::without_control_characters;

/// Write one record and its `\r\n` line end, a lone field left empty written as `""`.
pub fn record<S: AsRef<str>>(fields: &[S]) -> String {
    let cells: Vec<String> = fields.iter().map(|field| spreadsheet_safe(&without_control_characters(field.as_ref()))).collect();
    let mut line = if let [only] = &cells[..]
        && only.is_empty()
    {
        "\"\"".to_string()
    } else {
        cells.iter().map(|cell| quoted_when_needed(cell)).collect::<Vec<_>>().join(",")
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
