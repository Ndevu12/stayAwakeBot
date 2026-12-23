//! Parses a command line saw accepts.

mod parse;
mod word_kinds;
pub mod value_types;

pub use parse::parse;
pub use saw_present::command_line::{Command, Convert, Count, Exclusive, Opt, Positional, Takes, Value};

use std::collections::BTreeMap;
use std::path::Path;

use saw_utils::encodings::surrogate_text::SurrogateText;

/// A parsed command line: the command path as typed and every stored value.
#[derive(Debug, Clone, PartialEq)]
pub struct Parsed {
    pub command: Vec<String>,
    pub values: BTreeMap<String, Value>,
}

impl Parsed {
    /// Tell whether a flag was given. Takes its stored name. Returns the answer.
    pub fn flag(&self, dest: &str) -> bool {
        matches!(self.values.get(dest), Some(Value::Flag(true)))
    }

    /// Read a list. Takes its stored name. Returns the words, or none.
    pub fn list(&self, dest: &str) -> &[String] {
        match self.values.get(dest) {
            Some(Value::List(words)) => words,
            Some(Value::Paths(_)) => unreachable!("{dest} names paths"),
            _ => &[],
        }
    }

    /// Read the paths and patterns an argument names, exactly as given.
    pub fn paths(&self, dest: &str) -> &[SurrogateText] {
        match self.values.get(dest) {
            Some(Value::Paths(named)) => named,
            Some(Value::List(_)) => unreachable!("{dest} names no paths"),
            _ => &[],
        }
    }

    /// Read the one path an option names, exactly as given.
    pub fn path(&self, dest: &str) -> Option<&Path> {
        match self.values.get(dest) {
            Some(Value::Path(named)) => Some(Path::new(named)),
            Some(Value::Text(_)) => unreachable!("{dest} names no path"),
            _ => None,
        }
    }

    /// Read a text value. Takes its stored name. Returns the text, or none.
    pub fn text(&self, dest: &str) -> Option<&str> {
        match self.values.get(dest) {
            Some(Value::Text(text)) => Some(text),
            Some(Value::Path(_)) => unreachable!("{dest} names a path"),
            _ => None,
        }
    }
}

/// What reading a command line came to.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Run(Parsed),
    Help(Vec<String>),
    Version,
}

/// A command line saw refuses: the command it was for and what is wrong.
#[derive(Debug, Clone, PartialEq)]
pub struct Refused {
    pub prog: String,
    pub message: String,
}
