//! The `saw scan` options this build does not run yet: each refuses, naming itself.

use crate::arguments::{Parsed, Value};

/// Each option this build refuses: its stored name and how it is written.
const NOT_YET: [(&str, &str); 10] = [
    ("remote", "--remote"),
    ("user", "--user"),
    ("org", "--org"),
    ("external_audit", "--external"),
    ("deadline", "--deadline"),
    ("pager", "--pager"),
    ("progress", "--progress"),
    ("sarif", "--sarif"),
    ("reports_dir", "--reports-dir"),
    ("alert", "--alert"),
];

/// Name the first option given that this build does not run yet. Takes the parsed command line.
/// Returns the option in its written form, or None when every option given runs.
pub fn first_unported(parsed: &Parsed) -> Option<&'static str> {
    NOT_YET.iter().find(|(stored, _)| given(parsed, stored)).map(|(_, written)| *written)
}

/// Tell whether an option was given. Takes the parsed command line and the option's stored name.
/// Returns the answer.
fn given(parsed: &Parsed, stored: &str) -> bool {
    match parsed.values.get(stored) {
        None | Some(Value::Missing | Value::Flag(false)) => false,
        Some(Value::List(items)) => !items.is_empty(),
        Some(_) => true,
    }
}
