//! Describes a command line saw accepts, and parses one.

mod parse;
pub mod value_types;

pub use parse::parse;

use std::collections::BTreeMap;

/// What an option takes from the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Takes {
    Flag,
    Value,
    RepeatedValue,
}

/// How many words a positional argument takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Count {
    One,
    AnyNumber,
}

/// What a value turns into, or why it cannot.
pub type Convert = fn(&str) -> Result<Value, String>;

/// One option a command accepts.
#[derive(Debug, Clone)]
pub struct Opt {
    pub short: Option<&'static str>,
    pub long: Option<&'static str>,
    pub dest: &'static str,
    pub takes: Takes,
    pub choices: &'static [&'static str],
    pub convert: Option<Convert>,
    pub metavar: Option<&'static str>,
    pub absent_unless_given: bool,
    pub help: &'static str,
}

impl Opt {
    /// Describe a flag. Takes its short and long forms, the name it is stored under and its help.
    /// Returns the option.
    pub fn flag(short: Option<&'static str>, long: &'static str, dest: &'static str, help: &'static str) -> Opt {
        Opt { short, long: Some(long), dest, takes: Takes::Flag, choices: &[], convert: None, metavar: None, absent_unless_given: false, help }
    }

    /// Describe an option that takes one value. Takes its short and long forms, the name it is
    /// stored under, the name shown for its value and its help. Returns the option.
    pub fn value(short: Option<&'static str>, long: &'static str, dest: &'static str, metavar: Option<&'static str>, help: &'static str) -> Opt {
        Opt { takes: Takes::Value, metavar, ..Opt::flag(short, long, dest, help) }
    }

    /// Describe an option that may be given many times, each time with one value. Takes the same as
    /// `value`. Returns the option.
    pub fn repeated(short: Option<&'static str>, long: &'static str, dest: &'static str, metavar: Option<&'static str>, help: &'static str) -> Opt {
        Opt { takes: Takes::RepeatedValue, metavar, ..Opt::flag(short, long, dest, help) }
    }

    /// Return the option limited to the given values. Takes them.
    pub fn choosing(self, choices: &'static [&'static str]) -> Opt {
        Opt { choices, ..self }
    }

    /// Return the option with its value converted. Takes the conversion.
    pub fn converting(self, convert: Convert) -> Opt {
        Opt { convert: Some(convert), ..self }
    }

    /// Return the option without a default value.
    pub fn absent_unless_given(self) -> Opt {
        Opt { absent_unless_given: true, ..self }
    }

    /// Return the name errors use for the option: its forms joined by a slash.
    pub fn display(&self) -> String {
        [self.short, self.long].into_iter().flatten().collect::<Vec<_>>().join("/")
    }

    fn default(&self) -> Value {
        match self.takes {
            Takes::Flag => Value::Flag(false),
            Takes::Value => Value::Missing,
            Takes::RepeatedValue => Value::List(Vec::new()),
        }
    }
}

/// One positional argument a command accepts.
#[derive(Debug, Clone)]
pub struct Positional {
    pub dest: &'static str,
    pub count: Count,
    pub metavar: &'static str,
    pub help: &'static str,
}

/// One command, with its options, positional arguments and subcommands.
#[derive(Debug, Clone)]
pub struct Command {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub help: &'static str,
    pub description: &'static str,
    pub examples: &'static [(&'static str, &'static str)],
    pub options: Vec<Opt>,
    pub positionals: Vec<Positional>,
    pub subcommands: Vec<Command>,
    pub subcommand_dest: &'static str,
}

impl Command {
    /// Tell whether a word names this command. Takes the word. Returns the answer.
    pub fn is_named(&self, word: &str) -> bool {
        self.name == word || self.aliases.contains(&word)
    }
}

/// A value read from the command line.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Missing,
    Flag(bool),
    Text(String),
    Whole(i64),
    Number(f64),
    List(Vec<String>),
}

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
            _ => &[],
        }
    }

    /// Read a text value. Takes its stored name. Returns the text, or none.
    pub fn text(&self, dest: &str) -> Option<&str> {
        match self.values.get(dest) {
            Some(Value::Text(text)) => Some(text),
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
