//! Describes a command line saw accepts and renders its help.

mod command;
pub mod help;
mod option;
mod positional;

pub use command::{Command, Exclusive};
pub use option::{help_option, Convert, Opt, Takes, WhenAbsent};
pub use positional::{Count, Positional};

use std::ffi::OsString;

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::numbers::UnboundedInt;

/// A value read from the command line.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Missing,
    Flag(bool),
    Text(String),
    Whole(UnboundedInt),
    Number(f64),
    List(Vec<String>),
    /// One path, exactly as given.
    Path(OsString),
    /// Paths and patterns, exactly as given.
    Paths(Vec<SurrogateText>),
}
