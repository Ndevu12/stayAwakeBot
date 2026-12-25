//! Reads the values git's pull takes the way git reads them: a boolean that may be a number, a
//! rebase mode and a submodule recursion.

pub const REBASE_FALSE: &str = "false";
pub const REBASE_TRUE: &str = "true";
pub const REBASE_MERGES: &str = "merges";
pub const REBASE_INTERACTIVE: &str = "interactive";
pub const RECURSION_OFF: &str = "no";
const RECURSION_ON: &str = "on";
const RECURSION_ON_DEMAND: &str = "on-demand";
const C_SPACE: &[char] = &[' ', '\t', '\n', '\u{b}', '\u{c}', '\r'];
const INT_MIN: i128 = -(1 << 31);
const INT_MAX: i128 = (1 << 31) - 1;

/// Read a value the way git reads a boolean that may be something else: None for a value that is
/// not a boolean, true for a key given with no value.
pub fn parse_maybe_bool(value: Option<&str>) -> Option<bool> {
    let Some(value) = value else { return Some(true) };
    match value.to_lowercase().as_str() {
        "true" | "yes" | "on" => Some(true),
        "false" | "no" | "off" | "" => Some(false),
        _ => integer(value).map(|number| number != 0),
    }
}

/// Read an integer the way git reads one in a setting: C `strtoimax` in base 0, then an optional
/// k, m or g, within the range of a C int. None for text git refuses.
fn integer(text: &str) -> Option<i128> {
    let body = text.trim_start_matches(C_SPACE);
    let sign: i128 = if body.starts_with('-') { -1 } else { 1 };
    let body = body.strip_prefix(['-', '+']).unwrap_or(body);
    let hex = (body.starts_with("0x") || body.starts_with("0X")) && body[2..].starts_with(|c: char| c.is_ascii_hexdigit());
    let (base, body) = if hex { (16, &body[2..]) } else if body.starts_with('0') { (8, body) } else { (10, body) };
    let count = body.chars().take_while(|c| c.is_digit(base)).count();
    let unit: i128 = match &body[count..] {
        "" => 1,
        "k" | "K" => 1 << 10,
        "m" | "M" => 1 << 20,
        "g" | "G" => 1 << 30,
        _ => return None,
    };
    if count == 0 {
        return None;
    }
    let mut number: i128 = 0;
    for digit in body[..count].chars() {
        number = number.checked_mul(i128::from(base))?.checked_add(i128::from(digit.to_digit(base)?))?;
    }
    let number = number.checked_mul(sign)?.checked_mul(unit)?;
    (INT_MIN..=INT_MAX).contains(&number).then_some(number)
}

/// Read a `--rebase` or `pull.rebase` value the way git does: false, true, merges or interactive,
/// None for a value git refuses.
pub fn parse_rebase(value: Option<&str>) -> Option<&'static str> {
    if let Some(boolean) = parse_maybe_bool(value) {
        return Some(if boolean { REBASE_TRUE } else { REBASE_FALSE });
    }
    match value {
        Some("merges" | "m") => Some(REBASE_MERGES),
        Some("interactive" | "i") => Some(REBASE_INTERACTIVE),
        _ => None,
    }
}

/// Read a `--recurse-submodules` value the way git does: on, no or on-demand, or the value itself
/// when git refuses it.
pub fn parse_recursion(value: Option<&str>) -> String {
    match parse_maybe_bool(value) {
        Some(true) => RECURSION_ON.to_string(),
        Some(false) => RECURSION_OFF.to_string(),
        None if value == Some(RECURSION_ON_DEMAND) => RECURSION_ON_DEMAND.to_string(),
        None => value.unwrap_or("None").to_string(),
    }
}
