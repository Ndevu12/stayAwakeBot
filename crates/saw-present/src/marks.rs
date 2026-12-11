//! The marks and colours of saw's terminal output, as main's `utils.render` sets them: the glyph that
//! starts a line, the colour of a status or severity, and the one place a colour is written.

/// A scoped negative or a nudge, never an all-clear.
pub const INFO: &str = "•";
/// Act now.
pub const WARNING: &str = "⚠";
/// A labelled follow-on line: `→ fix: `, `→ details: `.
pub const DETAIL: &str = "→";
/// A separator between pieces of metadata.
pub const META: &str = "·";

const RESET: &str = "\x1b[0m";

/// The colour of a status label in the scan table. Takes the label. Returns its colour, None for a
/// label without one.
pub fn status_colour(label: &str) -> Option<&'static str> {
    match label {
        "INFECTED" => Some("\x1b[1;31m"),
        "SUSPECT" => Some("\x1b[33m"),
        "ERROR" => Some("\x1b[35m"),
        "RESIDUE" => Some("\x1b[36m"),
        "clean" => Some("\x1b[32m"),
        _ => None,
    }
}

/// The colour of a finding's severity tag. Takes the severity's name. Returns its colour, None for
/// a severity shown without one.
pub fn severity_colour(severity: &str) -> Option<&'static str> {
    match severity {
        "critical" => Some("\x1b[1;31m"),
        "high" => Some("\x1b[31m"),
        "medium" => Some("\x1b[33m"),
        _ => None,
    }
}

/// Colour text when colour is on and a colour is given. Takes the text, the colour and whether
/// colour is on. Returns the text, wrapped in the colour and a reset when both hold.
pub fn paint(text: &str, colour: Option<&str>, on: bool) -> String {
    match colour {
        Some(colour) if on => format!("{colour}{text}{RESET}"),
        _ => text.to_string(),
    }
}

/// Draw a horizontal rule. Takes its width in characters. Returns it.
pub fn rule(width: usize) -> String {
    "─".repeat(width)
}
