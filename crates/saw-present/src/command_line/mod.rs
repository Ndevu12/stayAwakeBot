//! Describes a command line saw accepts and renders its help.

mod command;
pub mod help;
mod option;
mod positional;

pub use command::{Command, Exclusive};
pub use option::{help_option, Convert, Opt, Takes, WhenAbsent};
pub use positional::{Count, Positional};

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
}
