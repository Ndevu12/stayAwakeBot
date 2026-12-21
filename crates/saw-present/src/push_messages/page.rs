//! How the push report is laid out on one stream: its colour and its width.

use saw_ui::icons;
use saw_ui::palette::{LINK, severity_colour};
use saw_ui::{block, marked_list, paint};

/// The most entries a list shows before saying how many more there are.
const SHOWN: usize = 5;

/// The layout of the push report: whether it is coloured, and its width.
#[derive(Debug, Clone, Copy)]
pub struct Page {
    pub colour: bool,
    pub width: usize,
}

impl Page {
    /// Give a wrapped line led by the icon for its meaning, coloured by it: ok, info, medium, warning, critical or unknown.
    pub fn headline(&self, meaning: &str, text: &str) -> Vec<String> {
        let icon = match meaning {
            "ok" => icons::OK,
            "critical" => icons::CRITICAL,
            "info" => icons::INFO,
            "unknown" => icons::UNKNOWN,
            _ => icons::WARNING,
        };
        block(text, 0, self.width, &format!("{icon}  "), None, false).iter().map(|line| paint(line, severity_colour(meaning), self.colour)).collect()
    }

    /// Give a list of up to five entries, and how many more there are.
    pub fn items(&self, entries: &[String]) -> Vec<String> {
        let more = entries.len().checked_sub(SHOWN).filter(|more| *more > 0).map(|more| format!("and {more} more"));
        let shown: Vec<&str> = entries.iter().take(SHOWN).map(String::as_str).chain(more.as_deref()).collect();
        marked_list(&shown, false, 5, self.width, 1, severity_colour("warning"), self.colour)
    }

    /// Give a wrapped follow-on sentence under a headline.
    pub fn note(&self, text: &str) -> Vec<String> {
        block(text, 3, self.width, "", None, false)
    }

    /// Give the command that deals with it on a labelled follow-on line.
    pub fn fix(&self, command: &str, label: &str) -> Vec<String> {
        let lead = paint(&format!("{} {label} ", icons::DETAIL), severity_colour("info"), self.colour);
        vec![format!("   {lead} {}", paint(command, Some(LINK), self.colour))]
    }
}
