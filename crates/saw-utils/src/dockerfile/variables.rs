//! The variables the builder expands words with at one point of a Dockerfile, each set by the last
//! `ARG` or `ENV` that gave it a value.

use std::collections::{HashMap, HashSet};

use super::arguments::Arguments;
use super::expansion::{Expanded, MOST_SUBSTITUTED_CHARACTERS, expand_word_within};
use super::instruction::Instruction;

/// The most characters all values together may hold before no more are taken from variables.
pub const MOST_HELD_CHARACTERS: usize = 1 << 18;

/// The most names a value keeps of the variables with no value, or not applied exactly, it rests on.
pub const MOST_LISTED_NAMES: usize = 32;

/// The longest name a value keeps in those lists.
pub const MOST_NAME_CHARACTERS: usize = 256;

/// Names the instruction that last set a variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VariableSource {
    Arg,
    Env,
}

/// Holds one variable: its name, value (none for an `ARG` without one), source, the names with no
/// value and not applied exactly that its value rests on, and whether those lists were cut short.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variable {
    pub name: String,
    pub value: Option<String>,
    pub source: VariableSource,
    pub unresolved: Vec<String>,
    pub inexact: Vec<String>,
    pub names_cut_short: bool,
}

/// Holds the variables in effect at one point of a Dockerfile, one entry per name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Variables {
    entries: Vec<Variable>,
    places: HashMap<String, usize>,
    held: usize,
    env_under_args: HashMap<String, Variable>,
}

impl Variables {
    /// Gives every variable, in the order first set.
    pub fn entries(&self) -> &[Variable] {
        &self.entries
    }

    /// Gives the variable with this name.
    pub fn get(&self, name: &str) -> Option<&Variable> {
        self.places.get(name).map(|place| &self.entries[*place])
    }

    /// Gives the value of the variable with this name.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(|variable| variable.value.as_deref())
    }

    /// Reads a word with these variables, the way the builder reads `ENV`, `USER` or `FROM`.
    pub fn expand(&self, text: &str, escape: char) -> Expanded {
        self.expand_within(text, escape, MOST_SUBSTITUTED_CHARACTERS)
    }

    /// Reads a word taking at most `room` characters from variables, what each value rests on added.
    fn expand_within(&self, text: &str, escape: char, room: usize) -> Expanded {
        let mut read = expand_word_within(text, escape, &|name| self.value(name), room);
        let mut unresolved: HashSet<String> = read.unresolved.iter().cloned().collect();
        let mut inexact: HashSet<String> = read.inexact.iter().cloned().collect();
        for variable in read.referenced.iter().filter_map(|name| self.get(name)) {
            unresolved.extend(variable.unresolved.iter().cloned());
            inexact.extend(variable.inexact.iter().cloned());
            read.names_cut_short |= variable.names_cut_short;
        }
        let (unresolved, unresolved_cut) = listed(unresolved);
        let (inexact, inexact_cut) = listed(inexact);
        (read.unresolved, read.inexact) = (unresolved, inexact);
        read.names_cut_short |= unresolved_cut || inexact_cut;
        read
    }

    /// Reads a value about to be held, within the room left after `taken` more characters. Gives
    /// it with its own name marked inexact when it was cut short.
    fn expand_for(&self, name: &str, text: &str, escape: char, taken: usize) -> Expanded {
        let room = MOST_SUBSTITUTED_CHARACTERS.min(MOST_HELD_CHARACTERS.saturating_sub(self.held + taken));
        let mut read = self.expand_within(text, escape, room);
        if read.cut_short && name.len() <= MOST_NAME_CHARACTERS {
            read.inexact.push(name.to_string());
        } else if read.cut_short {
            read.names_cut_short = true;
        }
        read
    }

    /// Sets a variable from what its value read to, replacing any earlier entry of that name.
    fn set(&mut self, name: &str, read: Option<Expanded>, source: VariableSource) {
        let (value, unresolved, inexact, names_cut_short) = match read {
            Some(read) => (Some(read.text), read.unresolved, read.inexact, read.names_cut_short),
            None => (None, Vec::new(), Vec::new(), false),
        };
        self.held += name.len() + value.as_ref().map_or(0, String::len);
        let variable = Variable { name: name.to_string(), value, source, unresolved, inexact, names_cut_short };
        if source == VariableSource::Env {
            if let Some(earlier) = self.env_under_args.remove(name) {
                self.held -= held_size(&earlier);
            }
        }
        match self.places.get(name) {
            Some(place) => {
                let earlier = std::mem::replace(&mut self.entries[*place], variable);
                if source == VariableSource::Arg && earlier.source == VariableSource::Env {
                    self.env_under_args.insert(name.to_string(), earlier);
                } else {
                    self.held -= held_size(&earlier);
                }
            }
            None => {
                self.places.insert(name.to_string(), self.entries.len());
                self.entries.push(variable);
            }
        }
    }

    /// Gives the variables a later stage built on this one starts with: every value, the last `ENV`
    /// value of a name put back over an `ARG` of this stage set after it.
    pub(crate) fn inherited(self) -> Variables {
        let mut env_under_args = self.env_under_args;
        let mut kept = Variables::default();
        for variable in self.entries {
            let carried = match variable.source {
                VariableSource::Env => variable,
                VariableSource::Arg => env_under_args.remove(&variable.name).unwrap_or(variable),
            };
            kept.held += held_size(&carried);
            kept.places.insert(carried.name.clone(), kept.entries.len());
            kept.entries.push(carried);
        }
        kept
    }

    /// Applies an `ARG` or `ENV` instruction. Gives the names whose values were cut short.
    pub(crate) fn apply(&mut self, instruction: &Instruction, escape: char, globals: Option<&Variables>) -> Vec<String> {
        let mut cut_short = Vec::new();
        match &instruction.arguments {
            Arguments::Declarations(declarations) if instruction.is("ARG") => {
                for declaration in declarations {
                    let read = match &declaration.raw_default {
                        Some(default) => Some(self.expand_for(&declaration.name, default, escape, declaration.name.len())),
                        None => globals.and_then(|globals| globals.get(&declaration.name)).filter(|global| global.value.is_some()).map(held_again),
                    };
                    if read.as_ref().is_some_and(|read| read.cut_short || read.names_cut_short) {
                        cut_short.push(declaration.name.clone());
                    }
                    if read.is_some() || self.get(&declaration.name).is_none() {
                        self.set(&declaration.name, read, VariableSource::Arg);
                    }
                }
            }
            Arguments::Pairs(pairs) if instruction.is("ENV") => {
                let mut taken = 0;
                let mut reads: Vec<(String, Expanded)> = Vec::new();
                for pair in pairs {
                    let key = self.expand_for(&pair.key, &pair.key, escape, taken);
                    let value = self.expand_for(&key.text, &pair.raw_value, escape, taken + key.text.len());
                    taken += key.text.len() + value.text.len();
                    reads.push((key.text.clone(), with_key_status(value, key)));
                }
                for (key, read) in reads {
                    if read.cut_short || read.names_cut_short {
                        cut_short.push(key.clone());
                    }
                    self.set(&key, Some(read), VariableSource::Env);
                }
            }
            _ => {}
        }
        cut_short
    }
}

/// Gives a held variable's value back in the form a new assignment takes.
fn held_again(variable: &Variable) -> Expanded {
    let text = variable.value.clone().unwrap_or_default();
    let (unresolved, inexact) = (variable.unresolved.clone(), variable.inexact.clone());
    Expanded { text, unresolved, inexact, names_cut_short: variable.names_cut_short, ..Expanded::default() }
}

/// Carries what an `ENV` key's reading found into the reading of its value.
fn with_key_status(mut value: Expanded, key: Expanded) -> Expanded {
    let (unresolved, unresolved_cut) = listed(value.unresolved.drain(..).chain(key.unresolved).collect());
    let (inexact, inexact_cut) = listed(value.inexact.drain(..).chain(key.inexact).collect());
    (value.unresolved, value.inexact) = (unresolved, inexact);
    value.cut_short |= key.cut_short;
    value.names_cut_short |= key.names_cut_short || unresolved_cut || inexact_cut;
    value
}

/// Sorts a set of names and keeps the first few short enough to keep. Gives them and whether any
/// were left out.
fn listed(names: HashSet<String>) -> (Vec<String>, bool) {
    let count = names.len();
    let mut sorted: Vec<String> = names.into_iter().filter(|name| name.len() <= MOST_NAME_CHARACTERS).collect();
    let mut cut_short = sorted.len() < count;
    sorted.sort();
    cut_short |= sorted.len() > MOST_LISTED_NAMES;
    sorted.truncate(MOST_LISTED_NAMES);
    (sorted, cut_short)
}

/// Gives the characters a variable's name and value take from the held budget.
fn held_size(variable: &Variable) -> usize {
    variable.name.len() + variable.value.as_ref().map_or(0, String::len)
}
