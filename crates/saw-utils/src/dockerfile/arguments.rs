//! The arguments of each kind of instruction, read into the parts later readers ask about.

use super::flags::Flag;
use super::forms::Form;
use super::instruction::Instruction;
use super::mounts::Mount;
use super::words::{ArgDeclaration, KeyValue};

/// Holds an instruction's arguments, read by the grammar of its keyword.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arguments {
    /// Holds the image and stage name of `FROM`.
    From(FromArguments),
    /// Holds the pairs of `ENV` or `LABEL`.
    Pairs(Vec<KeyValue>),
    /// Holds the declarations of `ARG`.
    Declarations(Vec<ArgDeclaration>),
    /// Holds the command and mounts of `RUN`.
    Run(RunArguments),
    /// Holds the command of `CMD`, `ENTRYPOINT` or `SHELL`.
    Command(Form),
    /// Holds the sources, destination and flags of `COPY` or `ADD`.
    Transfer(Transfer),
    /// Holds the user and group of `USER`.
    User(UserArguments),
    /// Holds the words of `EXPOSE` or `VOLUME`.
    List(Vec<String>),
    /// Holds the instruction `ONBUILD` defers.
    OnBuild(Box<Instruction>),
    /// Holds the text of any other instruction, trimmed.
    Text(String),
}

/// Holds `FROM image [AS name]`: the image as written and the stage name in lower case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FromArguments {
    pub image: String,
    pub stage_name: Option<String>,
}

/// Holds `RUN`: its command and each `--mount` it writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunArguments {
    pub form: Form,
    pub mounts: Vec<Mount>,
}

/// Holds `COPY` or `ADD`: sources and destination as written, whether they are a JSON array, and
/// the values of `--from`, `--chown` and `--chmod`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transfer {
    pub sources: Vec<String>,
    pub destination: Option<String>,
    pub exec_form: bool,
    pub from: Option<String>,
    pub chown: Option<String>,
    pub chmod: Option<String>,
}

impl Transfer {
    /// Builds a transfer from its paths and flags, the last path its destination.
    pub(crate) fn from_paths(mut paths: Vec<String>, exec_form: bool, flags: &[Flag]) -> Transfer {
        let destination = paths.pop();
        let value = |name: &str| flags.iter().rev().find(|flag| flag.name == name).and_then(|flag| flag.value.clone());
        Transfer { sources: paths, destination, exec_form, from: value("from"), chown: value("chown"), chmod: value("chmod") }
    }
}

/// Holds `USER user[:group]` as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserArguments {
    pub user: String,
    pub group: Option<String>,
}

impl UserArguments {
    /// Reads `user[:group]`, a colon inside a `${…}` reference kept in the user.
    pub fn parse(text: &str) -> UserArguments {
        let mut depth = 0usize;
        let mut previous = ' ';
        for (at, ch) in text.char_indices() {
            match ch {
                '{' if previous == '$' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                ':' if depth == 0 => return UserArguments { user: text[..at].to_string(), group: Some(text[at + 1..].to_string()) },
                _ => {}
            }
            previous = ch;
        }
        UserArguments { user: text.to_string(), group: None }
    }
}
