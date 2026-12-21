//! What `saw auth` prints: the sign-in and what it may do, and the GitHub App set up on this
//! machine.

pub mod app;
pub mod register;
pub mod status;

use saw_ui::paint;
use saw_ui::palette::{severity_colour, LINK};

/// How the report is drawn: whether colour is on and the width lines wrap at.
#[derive(Debug, Clone, Copy)]
pub struct Drawing {
    pub colour: bool,
    pub width: usize,
}

impl Drawing {
    /// Paint text in a severity's colour when colour is on.
    pub fn painted(&self, text: &str, severity: &str) -> String {
        paint(text, severity_colour(severity), self.colour)
    }

    /// Wrap a paragraph at an indent, with no marker.
    pub fn block(&self, text: &str, indent: usize) -> Vec<String> {
        saw_ui::block(text, indent, self.width, "", None, self.colour)
    }

    /// Wrap a paragraph at an indent, led by a marker painted in a severity's colour.
    pub fn marked(&self, text: &str, indent: usize, marker: &str, severity: &str) -> Vec<String> {
        saw_ui::block(text, indent, self.width, marker, severity_colour(severity), self.colour)
    }

    /// Paint a command or address in the link colour on its own line at an indent.
    pub fn command_line(&self, text: &str, indent: usize) -> String {
        " ".repeat(indent) + &paint(text, Some(LINK), self.colour)
    }
}

/// The GitHub App set up on this machine: whether it is set up, the fields of its file, where the
/// file is, and whether its installation is named in the environment.
#[derive(Debug, Clone, Default)]
pub struct AppView {
    pub configured: bool,
    pub file: Option<AppFile>,
    pub config_path: String,
    pub installation_in_environment: bool,
}

/// The fields of the App's file that saw shows.
#[derive(Debug, Clone, Default)]
pub struct AppFile {
    pub app_id: Option<String>,
    pub name: Option<String>,
    pub slug: Option<String>,
    pub installation_id: Option<String>,
}

/// Join lines and drop the blank space at their end.
pub fn joined(lines: &[String]) -> String {
    lines.join("\n").trim_end().to_string()
}
