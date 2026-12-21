//! A command: its options, positional arguments and subcommands.

use super::{Opt, Positional};

/// Options of which a command line may give only one, and when required must give one.
#[derive(Debug, Clone)]
pub struct Exclusive {
    pub dests: &'static [&'static str],
    pub required: bool,
}

/// One command, with its options, positional arguments and subcommands.
#[derive(Debug, Clone, Default)]
pub struct Command {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub help: Option<&'static str>,
    pub description: &'static str,
    pub examples: &'static [(&'static str, &'static str)],
    pub options: Vec<Opt>,
    pub positionals: Vec<Positional>,
    pub exclusive: Vec<Exclusive>,
    pub subcommands: Vec<Command>,
    pub subcommand_dest: &'static str,
    pub subcommand_metavar: &'static str,
    /// Set for a command this build parses but answers as not yet available.
    pub not_yet_available: bool,
}

impl Command {
    /// Tell whether a word names this command. Takes the word. Returns the answer.
    pub fn is_named(&self, word: &str) -> bool {
        self.name == word || self.aliases.contains(&word)
    }
}
