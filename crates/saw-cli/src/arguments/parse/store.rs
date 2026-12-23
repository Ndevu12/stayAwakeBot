//! Stores what each argument was given and follows a subcommand into its own command.

use super::{Flow, Level, Reading, Slot, HELP, VERSION};
use saw_platform::os_text::os_string_of_text;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::text_forms::{quoted_code_points, quoted_text};
use crate::arguments::{Convert, Outcome, Refused, Takes, Value};

impl Level<'_> {
    /// Read a word an argument that names no path was given, refusing one that is not text.
    pub(super) fn text_of<'w>(&self, slot: Slot, word: &'w SurrogateText) -> Result<&'w str, Refused> {
        word.as_str().ok_or_else(|| self.refuse_argument(slot, format!("{} is not UTF-8 text", quoted_code_points(&word.code_points()))))
    }

    /// Read a word an argument that names a path was given, exactly as given.
    pub(super) fn path_of(&self, slot: Slot, word: &SurrogateText) -> Result<Value, Refused> {
        os_string_of_text(word).map(Value::Path).ok_or_else(|| self.refuse_argument(slot, format!("{} names no path", quoted_code_points(&word.code_points()))))
    }

    pub(super) fn convert_one(&self, slot: Slot, word: &SurrogateText, convert: Option<Convert>, choices: &[&str]) -> Result<Value, Refused> {
        let word = self.text_of(slot, word)?;
        let value = match convert {
            Some(convert) => convert(word).map_err(|message| self.refuse_argument(slot, message))?,
            None => Value::Text(word.to_string()),
        };
        if !choices.is_empty() && !choices.contains(&word) {
            let listed: Vec<String> = choices.iter().map(|choice| quoted_text(choice)).collect();
            return Err(self.refuse_argument(slot, format!("invalid choice: {} (choose from {})", quoted_text(word), listed.join(", "))));
        }
        Ok(value)
    }

    pub(super) fn take(&self, reading: &mut Reading, slot: Slot, arguments: Vec<SurrogateText>, path: &mut Vec<String>) -> Result<Flow<()>, Refused> {
        reading.seen.insert(slot);
        let value = match slot {
            Slot::Option(index) => {
                let option = &self.options[index];
                match option.takes {
                    Takes::Flag => Value::Flag(true),
                    _ if option.names_a_path => self.path_of(slot, &arguments[0])?,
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
                        *entry = match (std::mem::replace(entry, Value::Missing), value) {
                            (Value::Paths(named), Value::Path(_)) => Value::Paths(named.into_iter().chain(arguments).collect()),
                            (_, Value::Path(_)) => Value::Paths(arguments),
                            (Value::List(words), Value::Text(word)) => Value::List(words.into_iter().chain([word]).collect()),
                            (_, Value::Text(word)) => Value::List(vec![word]),
                            (kept, _) => kept,
                        };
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

    pub(super) fn take_subcommand(&self, reading: &mut Reading, arguments: Vec<SurrogateText>, path: &mut Vec<String>) -> Result<Flow<()>, Refused> {
        let word = &arguments[0];
        let Some((sub, word)) = word.as_str().and_then(|word| Some((self.command.subcommands.iter().find(|sub| sub.is_named(word))?, word))) else {
            let listed: Vec<String> =
                self.command.subcommands.iter().flat_map(|sub| std::iter::once(sub.name).chain(sub.aliases.iter().copied())).map(quoted_text).collect();
            return Err(self.refuse_argument(Slot::Subcommands, format!("invalid choice: {} (choose from {})", quoted_code_points(&word.code_points()), listed.join(", "))));
        };
        reading.given.insert(Slot::Subcommands);
        reading.values.insert(self.command.subcommand_dest.to_string(), Value::Text(word.to_string()));
        path.push(word.to_string());
        let read = match Level::new(sub, format!("{} {}", self.prog, sub.name)).read(&arguments[1..], path)? {
            Flow::Done(outcome) => return Ok(Flow::Done(outcome)),
            Flow::Read(read) => read,
        };
        reading.values.extend(read.values);
        reading.later_extras.extend(read.extras);
        Ok(Flow::Read(()))
    }
}
