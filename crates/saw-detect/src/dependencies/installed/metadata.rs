//! Reads the `Name:` and `Version:` headers of an installed Python package's METADATA or PKG-INFO
//! file as main reads them: line by line, each line decoded with each byte that is not UTF-8
//! replaced.

use std::io::BufRead;

use saw_utils::characters::is_space;

/// Read one line, ended by `\n`, `\r\n` or `\r` as Python's text files end lines. Takes the
/// reader. Returns the line's bytes with its end, None at the end of the file, or the read error.
fn next_line(reader: &mut impl BufRead) -> std::io::Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok((!line.is_empty()).then_some(line));
        }
        let Some(end) = buffer.iter().position(|byte| *byte == b'\n' || *byte == b'\r') else {
            let length = buffer.len();
            line.extend_from_slice(buffer);
            reader.consume(length);
            continue;
        };
        let carriage_return = buffer[end] == b'\r';
        line.extend_from_slice(&buffer[..=end]);
        reader.consume(end + 1);
        if carriage_return && reader.fill_buf()?.first() == Some(&b'\n') {
            line.push(b'\n');
            reader.consume(1);
        }
        return Ok(Some(line));
    }
}

/// Tell whether a line, lowered as `str.lower` lowers it, starts with an ASCII header name. Takes
/// the line and the lowercase name. Returns the answer.
fn starts_with_header(line: &str, name: &str) -> bool {
    let mut chars = line.chars();
    name.chars().all(|wanted| chars.next().is_some_and(|ch| ch.is_ascii() && ch.to_ascii_lowercase() == wanted))
}

fn header_value(line: &str) -> String {
    line.split_once(':').map_or("", |(_, value)| value).trim_matches(is_space).to_string()
}

/// Read the `Name:` and `Version:` headers of a METADATA or PKG-INFO file, up to the first blank
/// line. Takes the reader. Returns the first of each found, or the read error.
pub(super) fn headers(reader: &mut impl BufRead) -> std::io::Result<(Option<String>, Option<String>)> {
    let (mut name, mut version) = (None::<String>, None::<String>);
    while let Some(bytes) = next_line(reader)? {
        let line = String::from_utf8_lossy(&bytes);
        if line.trim_matches(is_space).is_empty() {
            break;
        }
        if starts_with_header(&line, "name:") && name.is_none() {
            name = Some(header_value(&line));
        } else if starts_with_header(&line, "version:") && version.is_none() {
            version = Some(header_value(&line));
        }
        if name.as_deref().is_some_and(|name| !name.is_empty()) && version.as_deref().is_some_and(|version| !version.is_empty()) {
            break;
        }
    }
    Ok((name, version))
}
