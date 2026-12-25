//! The one place a colour escape is written.

/// The escape that ends a colour.
pub const RESET: &str = "\x1b[0m";

/// Colour text when colour is on and a colour is given. Takes the text, the colour and whether
/// colour is on. Returns the text, wrapped in the colour and a reset when both hold.
pub fn paint(text: &str, colour: Option<&str>, on: bool) -> String {
    match colour {
        Some(colour) if on && !colour.is_empty() => format!("{colour}{text}{RESET}"),
        _ => text.to_string(),
    }
}
