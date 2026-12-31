//! Writes CSV records the reader beside it reads back: fields split by commas, and a field holding a
//! comma, a double quote or a line end quoted, its double quotes doubled.

/// Write one record and its `\r\n` line end, a lone empty field written as `""`.
pub fn record<S: AsRef<str>>(fields: &[S]) -> String {
    let mut line = if let [only] = fields
        && only.as_ref().is_empty()
    {
        "\"\"".to_string()
    } else {
        fields.iter().map(|field| quoted_when_needed(field.as_ref())).collect::<Vec<_>>().join(",")
    };
    line.push_str("\r\n");
    line
}

fn quoted_when_needed(field: &str) -> String {
    if field.contains([',', '"', '\r', '\n']) { format!("\"{}\"", field.replace('"', "\"\"")) } else { field.to_string() }
}
