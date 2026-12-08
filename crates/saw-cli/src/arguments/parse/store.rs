//! Stores what each argument was given and follows a subcommand into its own command.

use super::{Flow, Level, Reading, Slot, HELP, VERSION};
use crate::arguments::quoting::python_quoted;
use crate::arguments::{Convert, Outcome, Refused, Takes, Value};

impl Level<'_> {
    pub(super) fn convert_one(&self, slot: Slot, word: &str, convert: Option<Convert>, choices: &[&str]) -> Result<Value, Refused> {
        let value = match convert {
            Some(convert) => convert(word).map_err(|message| self.refuse_argument(slot, message))?,
            None => Value::Text(word.to_string()),
        };
        if !choices.is_empty() && !choices.contains(&word) {
            let listed: Vec<String> = choices.iter().map(|choice| python_quoted(choice)).collect();
            return Err(self.refuse_argument(slot, format!("invalid choice: {} (choose from {})", python_quoted(word), listed.join(", "))));
        }
        Ok(value)
    }

    pub(super) fn take(&self, reading: &mut Reading, slot: Slot, arguments: Vec<String>, path: &mut Vec<String>) -> Result<Flow<()>, Refused> {
        reading.seen.insert(slot);
        let value = match slot {
            Slot::Option(index) => {
                let option = &self.options[index];
                match option.takes {
                    Takes::Flag => Value::Flag(true),
                    _ => self.convert_one(slot, &arguments[0], option.convert, option.choices)?,
                }
            }
            Slot::Positional(index) => self.positional_value(slot, &self.command.positionals[index], &arguments)?,
            Slot::Subcommands => return self.take_subcommand(reading, arguments, path),
        };
        if matches!(slot, Slot::Option(_)) || !arguments.is_empty() {
            reading.given.insert(slot);
            if let Slot::Option(index) = slot {
                self.check_conflicts(reading, index)?;
            }
        }
        match slot {
            Slot::Option(index) => {
                let option = &self.options[index];
                match (option.dest, option.takes) {
                    (HELP, _) => return Ok(Flow::Done(Outcome::Help(path.clone()))),
                    (VERSION, _) => return Ok(Flow::Done(Outcome::Version)),
                    (dest, Takes::RepeatedValue) => {
                        let entry = reading.values.entry(dest.to_string()).or_insert(Value::Missing);
                        let mut words = match std::mem::replace(entry, Value::Missing) {
                            Value::List(words) => words,
                            _ => Vec::new(),
                        };
                        if let Value::Text(word) = value {
                            words.push(word);
                        }
                        *entry = Value::List(words);
                    }
                    (dest, _) => {
                        reading.values.insert(dest.to_string(), value);
                    }
                }
            }
            Slot::Positional(index) => {
                reading.values.insert(self.command.positionals[index].dest.to_string(), value);
            }
            Slot::Subcommands => {}
        }
        Ok(Flow::Read(()))
    }

    pub(super) fn check_conflicts(&self, reading: &Reading, index: usize) -> Result<(), Refused> {
        let dest = self.options[index].dest;
        for group in self.command.exclusive.iter().filter(|group| group.dests.contains(&dest)) {
            for other in group.dests.iter().filter(|other| **other != dest) {
                let Some(other_index) = self.options.iter().position(|option| option.dest == *other) else { continue };
                if reading.given.contains(&Slot::Option(other_index)) {
                    return Err(self.refuse_argument(Slot::Option(index), format!("not allowed with argument {}", self.options[other_index].display())));
                }
            }
        }
        Ok(())
    }

    pub(super) fn take_subcommand(&self, reading: &mut Reading, arguments: Vec<String>, path: &mut Vec<String>) -> Result<Flow<()>, Refused> {
        let word = &arguments[0];
        let Some(sub) = self.command.subcommands.iter().find(|sub| sub.is_named(word)) else {
            let listed: Vec<String> =
                self.command.subcommands.iter().flat_map(|sub| std::iter::once(sub.name).chain(sub.aliases.iter().copied())).map(python_quoted).collect();
            return Err(self.refuse_argument(Slot::Subcommands, format!("invalid choice: {} (choose from {})", python_quoted(word), listed.join(", "))));
        };
        reading.given.insert(Slot::Subcommands);
        reading.values.insert(self.command.subcommand_dest.to_string(), Value::Text(word.clone()));
        path.push(word.clone());
        let read = match Level::new(sub, format!("{} {}", self.prog, sub.name)).read(&arguments[1..], path)? {
            Flow::Done(outcome) => return Ok(Flow::Done(outcome)),
            Flow::Read(read) => read,
        };
        reading.values.extend(read.values);
        reading.later_extras.extend(read.extras);
        Ok(Flow::Read(()))
    }
}
