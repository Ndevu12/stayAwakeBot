//! An option a command accepts: its names, what it takes and what it holds when absent.

use super::Value;

/// What an option takes from the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Takes {
    Flag,
    Value,
    RepeatedValue,
}

/// What an option holds when a command line does not give it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenAbsent {
    Empty,
    NotStored,
    Text(&'static str),
    NoList,
}

/// What a value turns into, or why it cannot.
pub type Convert = fn(&str) -> Result<Value, String>;

/// One option a command accepts.
#[derive(Debug, Clone)]
pub struct Opt {
    pub names: &'static [&'static str],
    pub dest: &'static str,
    pub takes: Takes,
    pub choices: &'static [&'static str],
    pub convert: Option<Convert>,
    pub metavar: Option<&'static str>,
    pub when_absent: WhenAbsent,
    pub required: bool,
    pub hidden: bool,
    pub names_a_path: bool,
    pub help: &'static str,
}

impl Opt {
    /// Describe a flag. Takes its names, the name it is stored under and its help. Returns the
    /// option.
    pub fn flag(names: &'static [&'static str], dest: &'static str, help: &'static str) -> Opt {
        Opt {
            names,
            dest,
            takes: Takes::Flag,
            choices: &[],
            convert: None,
            metavar: None,
            when_absent: WhenAbsent::Empty,
            required: false,
            hidden: false,
            names_a_path: false,
            help,
        }
    }

    /// Describe an option that takes one value. Takes its names, the name it is stored under, the
    /// name shown for its value and its help. Returns the option.
    pub fn value(names: &'static [&'static str], dest: &'static str, metavar: Option<&'static str>, help: &'static str) -> Opt {
        Opt { takes: Takes::Value, metavar, ..Opt::flag(names, dest, help) }
    }

    /// Describe an option that may be given many times, each time with one value. Takes the same as
    /// `value`. Returns the option.
    pub fn repeated(names: &'static [&'static str], dest: &'static str, metavar: Option<&'static str>, help: &'static str) -> Opt {
        Opt { takes: Takes::RepeatedValue, metavar, ..Opt::flag(names, dest, help) }
    }

    /// Return the option limited to the given values. Takes them.
    pub fn choosing(self, choices: &'static [&'static str]) -> Opt {
        Opt { choices, ..self }
    }

    /// Return the option with its value converted. Takes the conversion.
    pub fn converting(self, convert: Convert) -> Opt {
        Opt { convert: Some(convert), ..self }
    }

    /// Return the option with a default text. Takes the text.
    pub fn defaulting_to(self, text: &'static str) -> Opt {
        Opt { when_absent: WhenAbsent::Text(text), ..self }
    }

    /// Return the option with no default value.
    pub fn absent_unless_given(self) -> Opt {
        Opt { when_absent: WhenAbsent::NotStored, ..self }
    }

    /// Return the repeated option holding no list until it is given.
    pub fn no_list_unless_given(self) -> Opt {
        Opt { when_absent: WhenAbsent::NoList, ..self }
    }

    /// Return the option marked as one every command line must give.
    pub fn required(self) -> Opt {
        Opt { required: true, ..self }
    }

    /// Return the option holding a path exactly as given.
    pub fn naming_a_path(self) -> Opt {
        Opt { names_a_path: true, ..self }
    }

    /// Return the option left out of the help.
    pub fn hidden(self) -> Opt {
        Opt { hidden: true, ..self }
    }

    /// Return the name errors use for the option: its names joined by a slash.
    pub fn display(&self) -> String {
        self.names.join("/")
    }

    /// Return the value the option holds before the command line is read, or none when it is
    /// stored only once given.
    pub fn initial(&self) -> Option<Value> {
        match (self.when_absent, self.takes) {
            (WhenAbsent::NotStored, _) => None,
            (WhenAbsent::Text(text), _) => Some(Value::Text(text.to_string())),
            (_, Takes::Flag) => Some(Value::Flag(false)),
            (WhenAbsent::Empty, Takes::RepeatedValue) if self.names_a_path => Some(Value::Paths(Vec::new())),
            (WhenAbsent::Empty, Takes::RepeatedValue) => Some(Value::List(Vec::new())),
            _ => Some(Value::Missing),
        }
    }
}

/// Return the `-h/--help` option every command carries.
pub fn help_option() -> Opt {
    Opt::flag(&["-h", "--help"], "help", "show this help message and exit")
}
