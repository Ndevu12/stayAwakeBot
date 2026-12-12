//! Writes text, bytes and floats in the forms main's Python writes them: `repr` of a string, of
//! bytes, of a float and of a list of texts.

use crate::characters::is_printable;

/// Quote text as Python's `repr` writes a string. Takes the text. Returns the quoted text.
pub fn quoted_text(text: &str) -> String {
    quoted_code_points(&text.chars().map(u32::from).collect::<Vec<_>>())
}

/// Write a list of texts as Python's `repr` writes a list. Takes the texts. Returns the written
/// list.
pub fn listed(texts: &[String]) -> String {
    format!("[{}]", texts.iter().map(|text| quoted_text(text)).collect::<Vec<_>>().join(", "))
}

/// Quote code points, lone surrogates included, as Python's `repr` writes a string. Takes the code
/// points. Returns the quoted text.
pub fn quoted_code_points(points: &[u32]) -> String {
    let has = |wanted: char| points.contains(&u32::from(wanted));
    let quote = if has('\'') && !has('"') { '"' } else { '\'' };
    let mut written = String::from(quote);
    for &point in points {
        match char::from_u32(point) {
            Some('\\') => written.push_str("\\\\"),
            Some('\t') => written.push_str("\\t"),
            Some('\n') => written.push_str("\\n"),
            Some('\r') => written.push_str("\\r"),
            Some(ch) if ch == quote => {
                written.push('\\');
                written.push(ch);
            }
            Some(ch) if point >= 0x20 && point != 0x7f && (point < 0x7f || is_printable(ch)) => written.push(ch),
            _ if point <= 0xff => written.push_str(&format!("\\x{point:02x}")),
            _ if point <= 0xffff => written.push_str(&format!("\\u{point:04x}")),
            _ => written.push_str(&format!("\\U{point:08x}")),
        }
    }
    written.push(quote);
    written
}

/// Quote bytes as Python's `repr` writes them. Takes the bytes. Returns the quoted text.
pub fn quoted_bytes(bytes: &[u8]) -> String {
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') { b'"' } else { b'\'' };
    let mut written = format!("b{}", char::from(quote));
    for &byte in bytes {
        match byte {
            b'\\' => written.push_str("\\\\"),
            b'\t' => written.push_str("\\t"),
            b'\n' => written.push_str("\\n"),
            b'\r' => written.push_str("\\r"),
            byte if byte == quote => {
                written.push('\\');
                written.push(char::from(byte));
            }
            0x20..0x7f => written.push(char::from(byte)),
            byte => written.push_str(&format!("\\x{byte:02x}")),
        }
    }
    written.push(char::from(quote));
    written
}

/// Write a float as Python's `repr` writes it. Takes the float. Returns the text.
pub fn float_text(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    if value == 0.0 {
        return if value.is_sign_negative() { "-0.0" } else { "0.0" }.to_string();
    }
    let scientific = format!("{value:e}");
    let (mantissa, exponent) = scientific.split_once('e').expect("{:e} writes an exponent");
    let exponent: i32 = exponent.parse().expect("{:e} writes a whole exponent");
    let digits: String = mantissa.trim_start_matches('-').chars().filter(|c| *c != '.').collect();
    let body = if (-4..16).contains(&exponent) {
        fixed(&digits, exponent)
    } else {
        let (first, rest) = digits.split_at(1);
        let fraction = if rest.is_empty() { String::new() } else { format!(".{rest}") };
        format!("{first}{fraction}e{}{:02}", if exponent < 0 { '-' } else { '+' }, exponent.abs())
    };
    if value.is_sign_negative() { format!("-{body}") } else { body }
}

fn fixed(digits: &str, exponent: i32) -> String {
    if exponent < 0 {
        return format!("0.{}{digits}", "0".repeat((-exponent - 1) as usize));
    }
    let whole = exponent as usize + 1;
    if digits.len() <= whole {
        format!("{digits}{}.0", "0".repeat(whole - digits.len()))
    } else {
        format!("{}.{}", &digits[..whole], &digits[whole..])
    }
}
