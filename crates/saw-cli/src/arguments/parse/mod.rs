//! Reads a command line the way main's argparse reads it, one step of its loop per module.

use std::collections::{BTreeMap, BTreeSet};

use saw_present::command_line::help_option;
use saw_utils::encodings::surrogate_text::SurrogateText;

mod options;
mod positionals;
mod read;
mod store;

use super::{Command, Opt, Outcome, Parsed, Refused, Value};

/// Write a word for a refusal, with an escape for each byte that is not UTF-8.
fn escaped(word: &SurrogateText) -> String {
    word.view().points().map(|point| char::from_u32(point).map_or_else(|| format!("\\u{point:04x}"), String::from)).collect()
}

const TARGET_LISTS: [&str; 2] = ["paths", "targets"];
const HELP: &str = "help";
const VERSION: &str = "version";

/// Read a command line. Takes the root command and the words after the program name. Returns the
/// outcome, or the command line refused.
pub fn parse<W: Clone + Into<SurrogateText>>(root: &Command, argv: &[W]) -> Result<Outcome, Refused> {
    let mut path = Vec::new();
    let words: Vec<SurrogateText> = argv.iter().cloned().map(Into::into).collect();
    let read = match Level::new(root, "saw".to_string()).read(&words, &mut path)? {
        Flow::Done(outcome) => return Ok(outcome),
        Flow::Read(read) => read,
    };
    let Read { mut values, extras } = read;
    if !extras.is_empty() {
        let list = TARGET_LISTS.iter().find(|name| matches!(values.get(**name), Some(Value::Paths(_))));
        match list {
            Some(name) if !extras.iter().any(|word| word.view().starts_with("-")) => {
                if let Some(Value::Paths(words)) = values.get_mut(*name) {
                    words.extend(extras);
                }
            }
            _ => return Err(Refused { prog: "saw".into(), message: format!("unrecognized arguments: {}", extras.iter().map(escaped).collect::<Vec<_>>().join(" ")) }),
        }
    }
    Ok(Outcome::Run(Parsed { command: path, values }))
}

struct Read {
    values: BTreeMap<String, Value>,
    extras: Vec<SurrogateText>,
}

enum Flow<T> {
    Done(Outcome),
    Read(T),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Slot {
    Option(usize),
    Positional(usize),
    Subcommands,
}

#[derive(Clone)]
struct Match {
    option: Option<usize>,
    name: String,
    separator: Option<String>,
    explicit: Option<SurrogateText>,
}

struct Level<'a> {
    command: &'a Command,
    prog: String,
    options: Vec<Opt>,
    slots: Vec<Slot>,
}

struct Reading<'w> {
    argv: &'w [SurrogateText],
    pattern: Vec<char>,
    matches: BTreeMap<usize, Vec<Match>>,
    values: BTreeMap<String, Value>,
    extras: Vec<SurrogateText>,
    later_extras: Vec<SurrogateText>,
    seen: BTreeSet<Slot>,
    given: BTreeSet<Slot>,
    next_slot: usize,
}

impl<'a> Level<'a> {
    fn new(command: &'a Command, prog: String) -> Level<'a> {
        let options: Vec<Opt> = std::iter::once(help_option()).chain(command.options.iter().cloned()).collect();
        let mut slots: Vec<Slot> = (0..command.positionals.len()).map(Slot::Positional).collect();
        if !command.subcommands.is_empty() {
            slots.push(Slot::Subcommands);
        }
        Level { command, prog, options, slots }
    }

    fn refuse(&self, message: String) -> Refused {
        Refused { prog: self.prog.clone(), message }
    }

    fn slot_name(&self, slot: Slot) -> String {
        match slot {
            Slot::Option(index) => self.options[index].display(),
            Slot::Positional(index) => self.command.positionals[index].display().to_string(),
            Slot::Subcommands => self.command.subcommand_metavar.to_string(),
        }
    }

    fn refuse_argument(&self, slot: Slot, message: String) -> Refused {
        self.refuse(format!("argument {}: {message}", self.slot_name(slot)))
    }
}
