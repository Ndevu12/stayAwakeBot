use std::collections::BTreeMap;

use super::{Command, Count, Opt, Outcome, Parsed, Refused, Takes, Value};

const TARGET_LISTS: [&str; 2] = ["paths", "targets"];
const HELP: &str = "help";
const VERSION: &str = "version";

enum Step {
    Done(Outcome),
    Next,
}

struct Level<'a> {
    command: &'a Command,
    prog: String,
    options: Vec<Opt>,
}

/// Read a command line. Takes the root command and the words after the program name. Returns the
/// outcome, or the command line refused.
pub fn parse(root: &Command, argv: &[String]) -> Result<Outcome, Refused> {
    let mut values = BTreeMap::new();
    let mut path = Vec::new();
    let mut unrecognized = Vec::new();
    if let Some(outcome) = parse_level(root, "saw".to_string(), argv, &mut path, &mut values, &mut unrecognized)? {
        return Ok(outcome);
    }
    if !unrecognized.is_empty() {
        let list = TARGET_LISTS.iter().find(|name| matches!(values.get(**name), Some(Value::List(_))));
        match list {
            Some(name) if !unrecognized.iter().any(|word| word.starts_with('-')) => {
                if let Some(Value::List(words)) = values.get_mut(*name) {
                    words.extend(unrecognized);
                }
            }
            _ => return Err(Refused { prog: "saw".into(), message: format!("unrecognized arguments: {}", unrecognized.join(" ")) }),
        }
    }
    Ok(Outcome::Run(Parsed { command: path, values }))
}

fn help_option() -> Opt {
    Opt::flag(Some("-h"), "--help", HELP, "show this help message and exit")
}

fn parse_level(
    command: &Command,
    prog: String,
    argv: &[String],
    path: &mut Vec<String>,
    values: &mut BTreeMap<String, Value>,
    unrecognized: &mut Vec<String>,
) -> Result<Option<Outcome>, Refused> {
    let level = Level { command, prog, options: std::iter::once(help_option()).chain(command.options.iter().cloned()).collect() };
    if !command.subcommands.is_empty() {
        values.insert(command.subcommand_dest.to_string(), Value::Missing);
    }
    for option in &level.options {
        if option.dest != HELP && option.dest != VERSION && !option.absent_unless_given {
            values.insert(option.dest.to_string(), option.default());
        }
    }
    let mut positionals: Vec<String> = Vec::new();
    let mut only_positionals = false;
    let mut index = 0;
    while index < argv.len() {
        let word = &argv[index];
        index += 1;
        if only_positionals {
            positionals.push(word.clone());
            continue;
        }
        if word == "--" {
            only_positionals = true;
            continue;
        }
        if !level.is_option_like(word) {
            if !command.subcommands.is_empty() {
                let Some(sub) = command.subcommands.iter().find(|sub| sub.is_named(word)) else {
                    return Err(level.refuse(format!("argument <command>: invalid choice: '{word}' (choose from {})", choices_of(command))));
                };
                values.insert(command.subcommand_dest.to_string(), Value::Text(word.clone()));
                path.push(word.clone());
                let sub_prog = format!("{} {}", level.prog, sub.name);
                return parse_level(sub, sub_prog, &argv[index..], path, values, unrecognized);
            }
            positionals.push(word.clone());
            continue;
        }
        match level.apply_option(word, argv, &mut index, path, values, unrecognized)? {
            Step::Done(outcome) => return Ok(Some(outcome)),
            Step::Next => {}
        }
    }
    level.assign_positionals(positionals, values, unrecognized)?;
    Ok(None)
}

fn choices_of(command: &Command) -> String {
    command
        .subcommands
        .iter()
        .flat_map(|sub| std::iter::once(sub.name).chain(sub.aliases.iter().copied()))
        .map(|name| format!("'{name}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn is_negative_number(word: &str) -> bool {
    let digits = &word[1..];
    !digits.is_empty()
        && (digits.chars().all(|c| c.is_ascii_digit())
            || digits.split_once('.').is_some_and(|(whole, part)| whole.chars().all(|c| c.is_ascii_digit()) && !part.is_empty() && part.chars().all(|c| c.is_ascii_digit())))
}

impl Level<'_> {
    fn refuse(&self, message: String) -> Refused {
        Refused { prog: self.prog.clone(), message }
    }

    fn long_matches(&self, given: &str) -> Vec<&Opt> {
        if let Some(exact) = self.options.iter().find(|option| option.long == Some(given)) {
            return vec![exact];
        }
        self.options.iter().filter(|option| option.long.is_some_and(|long| long.starts_with(given))).collect()
    }

    fn short(&self, given: &str) -> Option<&Opt> {
        self.options.iter().find(|option| option.short == Some(given))
    }

    fn is_option_like(&self, word: &str) -> bool {
        if !word.starts_with('-') || word == "-" {
            return false;
        }
        let head = word.split_once('=').map_or(word, |(head, _)| head);
        if self.options.iter().any(|option| option.long == Some(head) || option.short == Some(head)) {
            return true;
        }
        if is_negative_number(word) {
            return false;
        }
        !word.contains(' ')
    }

    fn apply_option(
        &self,
        word: &str,
        argv: &[String],
        index: &mut usize,
        path: &[String],
        values: &mut BTreeMap<String, Value>,
        unrecognized: &mut Vec<String>,
    ) -> Result<Step, Refused> {
        if word.starts_with("--") {
            let (given, explicit) = match word.split_once('=') {
                Some((given, value)) => (given, Some(value.to_string())),
                None => (word, None),
            };
            let matches = self.long_matches(given);
            return match matches.as_slice() {
                [] => {
                    unrecognized.push(word.to_string());
                    Ok(Step::Next)
                }
                [option] => {
                    let option = (*option).clone();
                    self.store(&option, explicit, argv, index, path, values)
                }
                several => {
                    let names: Vec<&str> = several.iter().filter_map(|option| option.long).collect();
                    Err(self.refuse(format!("ambiguous option: {given} could match {}", names.join(", "))))
                }
            };
        }
        if let Some((head, value)) = word.split_once('=') {
            if let Some(option) = self.short(head) {
                let option = option.clone();
                return self.store(&option, Some(value.to_string()), argv, index, path, values);
            }
        }
        let mut rest = word[1..].to_string();
        loop {
            let mut chars = rest.chars();
            let Some(letter) = chars.next() else { return Ok(Step::Next) };
            let remainder: String = chars.collect();
            let Some(option) = self.short(&format!("-{letter}")).cloned() else {
                unrecognized.push(word.to_string());
                return Ok(Step::Next);
            };
            if option.takes != Takes::Flag {
                let explicit = (!remainder.is_empty()).then_some(remainder);
                return self.store(&option, explicit, argv, index, path, values);
            }
            if let Step::Done(outcome) = self.store(&option, None, argv, index, path, values)? {
                return Ok(Step::Done(outcome));
            }
            if remainder.is_empty() {
                return Ok(Step::Next);
            }
            if self.short(&format!("-{}", remainder.chars().next().unwrap_or_default())).is_none() {
                unrecognized.push(format!("-{remainder}"));
                return Ok(Step::Next);
            }
            rest = remainder;
        }
    }

    fn store(
        &self,
        option: &Opt,
        explicit: Option<String>,
        argv: &[String],
        index: &mut usize,
        path: &[String],
        values: &mut BTreeMap<String, Value>,
    ) -> Result<Step, Refused> {
        if option.takes == Takes::Flag {
            if let Some(value) = explicit {
                return Err(self.refuse(format!("argument {}: ignored explicit argument '{value}'", option.display())));
            }
            match option.dest {
                HELP => return Ok(Step::Done(Outcome::Help(path.to_vec()))),
                VERSION => return Ok(Step::Done(Outcome::Version)),
                dest => {
                    values.insert(dest.to_string(), Value::Flag(true));
                }
            }
            return Ok(Step::Next);
        }
        let given = match explicit {
            Some(value) => value,
            None => match argv.get(*index) {
                Some(next) if !self.is_option_like(next) => {
                    *index += 1;
                    next.clone()
                }
                _ => return Err(self.refuse(format!("argument {}: expected one argument", option.display()))),
            },
        };
        let value = match option.convert {
            Some(convert) => convert(&given).map_err(|message| self.refuse(format!("argument {}: {message}", option.display())))?,
            None => Value::Text(given.clone()),
        };
        if !option.choices.is_empty() && !option.choices.contains(&given.as_str()) {
            let listed: Vec<String> = option.choices.iter().map(|choice| format!("'{choice}'")).collect();
            return Err(self.refuse(format!("argument {}: invalid choice: '{given}' (choose from {})", option.display(), listed.join(", "))));
        }
        match option.takes {
            Takes::RepeatedValue => {
                let entry = values.entry(option.dest.to_string()).or_insert_with(|| Value::List(Vec::new()));
                if let Value::List(words) = entry {
                    words.push(given);
                }
            }
            _ => {
                values.insert(option.dest.to_string(), value);
            }
        }
        Ok(Step::Next)
    }

    fn assign_positionals(&self, mut words: Vec<String>, values: &mut BTreeMap<String, Value>, unrecognized: &mut Vec<String>) -> Result<(), Refused> {
        let mut missing = Vec::new();
        for positional in &self.command.positionals {
            match positional.count {
                Count::One if words.is_empty() => missing.push(positional.metavar),
                Count::One => {
                    values.insert(positional.dest.to_string(), Value::Text(words.remove(0)));
                }
                Count::AnyNumber => {
                    values.insert(positional.dest.to_string(), Value::List(std::mem::take(&mut words)));
                }
            }
        }
        if !missing.is_empty() {
            return Err(self.refuse(format!("the following arguments are required: {}", missing.join(", "))));
        }
        unrecognized.extend(words);
        Ok(())
    }
}
