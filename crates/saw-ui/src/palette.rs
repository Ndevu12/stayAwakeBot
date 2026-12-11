//! The colours of a severity, a status and a link, as main's `SEVERITY`, `STATUS` and `LINK` hold them.

/// The colour of a link.
pub const LINK: &str = "\x1b[1;36m";

/// The colour of a severity. Takes the severity's name. Returns its colour, None for a name main
/// gives none.
pub fn severity_colour(severity: &str) -> Option<&'static str> {
    match severity {
        "critical" | "warning" => Some("\x1b[1;31m"),
        "high" => Some("\x1b[31m"),
        "medium" | "low" => Some("\x1b[33m"),
        "info" => Some("\x1b[2m"),
        "unknown" => Some("\x1b[1;33m"),
        "ok" => Some("\x1b[32m"),
        _ => None,
    }
}

/// The colour of a status label. Takes the label. Returns its colour, None for a label without one.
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
