//! One instruction of a Dockerfile: its keyword, flags, arguments, heredocs, lines and stage.

use super::arguments::Arguments;
use super::flags::Flag;
use super::heredoc::Heredoc;

/// Holds one instruction: its keyword in upper case, the lines it spans, its text with
/// continuations joined, its flags, its arguments as written and as read, its heredocs and stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub keyword: String,
    pub line: usize,
    pub end_line: usize,
    pub text: String,
    pub flags: Vec<Flag>,
    pub raw_arguments: String,
    pub arguments: Arguments,
    pub heredocs: Vec<Heredoc>,
    pub stage: Option<usize>,
}

impl Instruction {
    /// Gives the last flag with this name, a later one replacing an earlier one.
    pub fn flag(&self, name: &str) -> Option<&Flag> {
        self.flags.iter().rev().find(|flag| flag.name == name)
    }

    /// Gives the value of the last flag with this name.
    pub fn flag_value(&self, name: &str) -> Option<&str> {
        self.flag(name).and_then(|flag| flag.value.as_deref())
    }

    /// Gives every flag with this name, in the order written, for flags such as `--mount`.
    pub fn flags_named<'i>(&'i self, name: &'i str) -> impl Iterator<Item = &'i Flag> + 'i {
        self.flags.iter().filter(move |flag| flag.name == name)
    }

    /// Gives whether the instruction is written with this keyword, in any case.
    pub fn is(&self, keyword: &str) -> bool {
        self.keyword.eq_ignore_ascii_case(keyword)
    }
}
