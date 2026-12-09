//! Decides the tag of an untagged scalar from its text, as main's YAML 1.1 resolver does.

use saw_model::python_text::surrogate_text::SurrogateText;

pub const STR_TAG: &str = "tag:yaml.org,2002:str";
pub const DEFAULT_SEQUENCE_TAG: &str = "tag:yaml.org,2002:seq";
pub const DEFAULT_MAPPING_TAG: &str = "tag:yaml.org,2002:map";

/// Each implicit tag main's resolver knows, in the order it tries them.
#[derive(Clone, Copy)]
enum Implicit {
    Bool,
    Float,
    Int,
    Merge,
    Null,
    Timestamp,
    Value,
    Yaml,
}

impl Implicit {
    fn tag(self) -> &'static str {
        match self {
            Implicit::Bool => "tag:yaml.org,2002:bool",
            Implicit::Float => "tag:yaml.org,2002:float",
            Implicit::Int => "tag:yaml.org,2002:int",
            Implicit::Merge => "tag:yaml.org,2002:merge",
            Implicit::Null => "tag:yaml.org,2002:null",
            Implicit::Timestamp => "tag:yaml.org,2002:timestamp",
            Implicit::Value => "tag:yaml.org,2002:value",
            Implicit::Yaml => "tag:yaml.org,2002:yaml",
        }
    }

    fn matches(self, text: &str) -> bool {
        match self {
            Implicit::Bool => {
                ["yes", "Yes", "YES", "no", "No", "NO", "true", "True", "TRUE", "false", "False", "FALSE", "on", "On", "ON", "off", "Off", "OFF"]
                    .contains(&text)
            }
            Implicit::Float => is_float(text),
            Implicit::Int => is_int(text),
            Implicit::Merge => text == "<<",
            Implicit::Null => ["~", "null", "Null", "NULL", ""].contains(&text),
            Implicit::Timestamp => is_timestamp(text),
            Implicit::Value => text == "=",
            Implicit::Yaml => ["!", "&", "*"].contains(&text),
        }
    }
}

/// Decide the tag of a scalar with no tag or the '!' tag. Takes its text and whether it may be
/// read like a plain scalar. Returns the tag.
pub fn resolve_scalar(value: &SurrogateText, implicit: (bool, bool)) -> &'static str {
    let Some(text) = value.as_str().filter(|_| implicit.0) else { return STR_TAG };
    let candidates: &[Implicit] = match text.chars().next() {
        None => &[Implicit::Null],
        Some('y' | 'Y' | 't' | 'T' | 'f' | 'F' | 'o' | 'O') => &[Implicit::Bool],
        Some('n' | 'N') => &[Implicit::Bool, Implicit::Null],
        Some('-' | '+') => &[Implicit::Float, Implicit::Int],
        Some('0'..='9') => &[Implicit::Float, Implicit::Int, Implicit::Timestamp],
        Some('.') => &[Implicit::Float],
        Some('<') => &[Implicit::Merge],
        Some('~') => &[Implicit::Null],
        Some('=') => &[Implicit::Value],
        Some('!' | '&' | '*') => &[Implicit::Yaml],
        Some(_) => &[],
    };
    let without_final_newline = text.strip_suffix('\n');
    candidates
        .iter()
        .find(|candidate| candidate.matches(text) || without_final_newline.is_some_and(|shorter| candidate.matches(shorter)))
        .map_or(STR_TAG, |candidate| candidate.tag())
}

/// Split off the characters at the start that a test accepts. Takes the text and the test.
/// Returns the accepted part and the rest.
fn take_while(text: &str, accepts: impl Fn(char) -> bool) -> (&str, &str) {
    let end = text.find(|ch: char| !accepts(ch)).unwrap_or(text.len());
    text.split_at(end)
}

fn digit_or_underscore(ch: char) -> bool {
    ch.is_ascii_digit() || ch == '_'
}

fn unsigned(text: &str) -> &str {
    text.strip_prefix(['-', '+']).unwrap_or(text)
}

/// Tell whether text is an exponent written `[eE][-+][0-9]+`, or nothing. Takes it. Returns the answer.
fn is_optional_exponent(text: &str) -> bool {
    text.is_empty() || text.strip_prefix(['e', 'E']).and_then(|rest| rest.strip_prefix(['-', '+'])).is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
}

/// Take one or more `:[0-5]?[0-9]` groups. Takes the text. Returns the rest, or None for text no group starts.
fn sexagesimal_groups(text: &str) -> Option<&str> {
    let mut rest = text;
    let mut groups = 0;
    while let Some(after) = rest.strip_prefix(':') {
        let (digits, next) = take_while(after, |ch| ch.is_ascii_digit());
        let fits = digits.len() == 1 || (digits.len() == 2 && digits.as_bytes()[0] <= b'5');
        if !fits {
            break;
        }
        rest = next;
        groups += 1;
    }
    (groups > 0).then_some(rest)
}

fn is_float(text: &str) -> bool {
    let signed = unsigned(text);
    let fixed = signed.starts_with(|ch: char| ch.is_ascii_digit()) && {
        let (_, rest) = take_while(signed, digit_or_underscore);
        rest.strip_prefix('.').is_some_and(|fraction| is_optional_exponent(take_while(fraction, digit_or_underscore).1))
    };
    let leading_dot = text.strip_prefix('.').is_some_and(|rest| {
        rest.starts_with(|ch: char| ch.is_ascii_digit()) && is_optional_exponent(take_while(rest, digit_or_underscore).1)
    });
    let sexagesimal = signed.starts_with(|ch: char| ch.is_ascii_digit()) && {
        let (_, rest) = take_while(signed, digit_or_underscore);
        sexagesimal_groups(rest).and_then(|rest| rest.strip_prefix('.')).is_some_and(|fraction| take_while(fraction, digit_or_underscore).1.is_empty())
    };
    let infinite = [".inf", ".Inf", ".INF"].contains(&signed);
    let not_a_number = [".nan", ".NaN", ".NAN"].contains(&text);
    fixed || leading_dot || sexagesimal || infinite || not_a_number
}

fn is_int(text: &str) -> bool {
    let signed = unsigned(text);
    let all = |rest: &str, accepts: fn(char) -> bool| !rest.is_empty() && rest.chars().all(accepts);
    let binary = signed.strip_prefix("0b").is_some_and(|rest| all(rest, |ch| ch == '0' || ch == '1' || ch == '_'));
    let octal = signed.strip_prefix('0').is_some_and(|rest| all(rest, |ch| ('0'..='7').contains(&ch) || ch == '_'));
    let decimal = signed == "0" || (signed.starts_with(['1', '2', '3', '4', '5', '6', '7', '8', '9']) && signed.chars().all(digit_or_underscore));
    let hexadecimal = signed.strip_prefix("0x").is_some_and(|rest| all(rest, |ch| ch.is_ascii_hexdigit() || ch == '_'));
    let sexagesimal = signed.starts_with(['1', '2', '3', '4', '5', '6', '7', '8', '9'])
        && sexagesimal_groups(take_while(signed, digit_or_underscore).1).is_some_and(str::is_empty);
    binary || octal || decimal || hexadecimal || sexagesimal
}

fn is_timestamp(text: &str) -> bool {
    let digits = |part: &str, counts: &[usize]| counts.contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit());
    let bytes = text.as_bytes();
    if bytes.len() == 10 && digits(&text[0..4], &[4]) && bytes[4] == b'-' && digits(&text[5..7], &[2]) && bytes[7] == b'-' && digits(&text[8..10], &[2]) {
        return true;
    }
    let (year, rest) = take_while(text, |ch| ch.is_ascii_digit());
    let Some(rest) = rest.strip_prefix('-').filter(|_| digits(year, &[4])) else { return false };
    let (month, rest) = take_while(rest, |ch| ch.is_ascii_digit());
    let Some(rest) = rest.strip_prefix('-').filter(|_| digits(month, &[1, 2])) else { return false };
    let (day, rest) = take_while(rest, |ch| ch.is_ascii_digit());
    if !digits(day, &[1, 2]) {
        return false;
    }
    let rest = match rest.strip_prefix(['T', 't']) {
        Some(rest) => rest,
        None => {
            let (separator, rest) = take_while(rest, |ch| ch == ' ' || ch == '\t');
            if separator.is_empty() {
                return false;
            }
            rest
        }
    };
    let (hour, rest) = take_while(rest, |ch| ch.is_ascii_digit());
    let Some(rest) = rest.strip_prefix(':').filter(|_| digits(hour, &[1, 2])) else { return false };
    let (minute, rest) = take_while(rest, |ch| ch.is_ascii_digit());
    let Some(rest) = rest.strip_prefix(':').filter(|_| digits(minute, &[2])) else { return false };
    let (second, rest) = take_while(rest, |ch| ch.is_ascii_digit());
    if !digits(second, &[2]) {
        return false;
    }
    let rest = rest.strip_prefix('.').map_or(rest, |fraction| take_while(fraction, |ch| ch.is_ascii_digit()).1);
    rest.is_empty() || is_zone(take_while(rest, |ch| ch == ' ' || ch == '\t').1)
}

/// Tell whether text is a time zone written `Z` or `[-+][0-9][0-9]?(:[0-9][0-9])?`. Takes it.
/// Returns the answer.
fn is_zone(text: &str) -> bool {
    if text == "Z" {
        return true;
    }
    let Some(rest) = text.strip_prefix(['-', '+']) else { return false };
    let (hours, rest) = take_while(rest, |ch| ch.is_ascii_digit());
    let minutes_ok = rest.is_empty() || rest.strip_prefix(':').is_some_and(|minutes| minutes.len() == 2 && minutes.bytes().all(|byte| byte.is_ascii_digit()));
    (hours.len() == 1 || hours.len() == 2) && minutes_ok
}
