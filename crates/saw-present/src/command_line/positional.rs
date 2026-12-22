//! A positional argument a command accepts.

/// How many words a positional argument takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Count {
    One,
    AnyNumber,
    AtLeastOne,
    Rest,
}

/// One positional argument a command accepts.
#[derive(Debug, Clone)]
pub struct Positional {
    pub dest: &'static str,
    pub count: Count,
    pub metavar: Option<&'static str>,
    pub choices: &'static [&'static str],
    pub names_paths: bool,
    pub help: &'static str,
}

impl Positional {
    /// Describe a positional argument. Takes the name it is stored under and how many words it
    /// takes. Returns the argument.
    pub fn new(dest: &'static str, count: Count) -> Positional {
        Positional { dest, count, metavar: None, choices: &[], names_paths: false, help: "" }
    }

    /// Return the argument shown under another name. Takes the name.
    pub fn shown_as(self, metavar: &'static str) -> Positional {
        Positional { metavar: Some(metavar), ..self }
    }

    /// Return the argument limited to the given values. Takes them.
    pub fn choosing(self, choices: &'static [&'static str]) -> Positional {
        Positional { choices, ..self }
    }

    /// Return the argument holding paths and patterns exactly as given.
    pub fn naming_paths(self) -> Positional {
        Positional { names_paths: true, ..self }
    }

    /// Return the argument with its help. Takes the help.
    pub fn explained(self, help: &'static str) -> Positional {
        Positional { help, ..self }
    }

    /// Return the name errors use for the argument.
    pub fn display(&self) -> &'static str {
        self.metavar.unwrap_or(self.dest)
    }
}
