//! Walks one command's words, option by option, then checks what the command requires.

use std::collections::{BTreeMap, BTreeSet};

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{Flow, Level, Read, Reading, Slot, HELP, VERSION};
use crate::arguments::{Count, Refused, Value};

impl Level<'_> {
    pub(super) fn read(&self, argv: &[SurrogateText], path: &mut Vec<String>) -> Result<Flow<Read>, Refused> {
        let mut reading = Reading {
            argv,
            pattern: Vec::new(),
            matches: BTreeMap::new(),
            values: BTreeMap::new(),
            extras: Vec::new(),
            later_extras: Vec::new(),
            seen: BTreeSet::new(),
            given: BTreeSet::new(),
            next_slot: 0,
        };
        for option in &self.options {
            if option.dest != HELP && option.dest != VERSION {
                if let Some(initial) = option.initial() {
                    reading.values.insert(option.dest.to_string(), initial);
                }
            }
        }
        for positional in &self.command.positionals {
            reading.values.insert(positional.dest.to_string(), Value::Missing);
        }
        if !self.command.subcommands.is_empty() {
            reading.values.insert(self.command.subcommand_dest.to_string(), Value::Missing);
        }
        let mut words = argv.iter().enumerate();
        while let Some((index, word)) = words.next() {
            if word.view().is("--") {
                reading.pattern.push('-');
                reading.pattern.extend(words.by_ref().map(|_| 'A'));
                break;
            }
            match self.parse_optional(word.view()) {
                None => reading.pattern.push('A'),
                Some(found) => {
                    reading.matches.insert(index, found);
                    reading.pattern.push('O');
                }
            }
        }
        let last_option = reading.matches.keys().next_back().copied();
        let mut start = 0;
        while let Some(last) = last_option.filter(|last| start <= *last) {
            let mut next = start;
            while next <= last && !reading.matches.contains_key(&next) {
                next += 1;
            }
            if start != next {
                let end = match self.consume_positionals(&mut reading, start, path)? {
                    Flow::Done(outcome) => return Ok(Flow::Done(outcome)),
                    Flow::Read(end) => end,
                };
                if end > start {
                    start = end;
                    continue;
                }
                start = end;
            }
            if !reading.matches.contains_key(&start) {
                reading.extras.extend(argv[start..next].iter().cloned());
                start = next;
            }
            start = match self.consume_optional(&mut reading, start, path)? {
                Flow::Done(outcome) => return Ok(Flow::Done(outcome)),
                Flow::Read(end) => end,
            };
        }
        let stop = match self.consume_positionals(&mut reading, start, path)? {
            Flow::Done(outcome) => return Ok(Flow::Done(outcome)),
            Flow::Read(end) => end,
        };
        reading.extras.extend(argv[stop..].iter().cloned());
        self.check_required(&reading)?;
        let mut extras = reading.extras;
        extras.extend(reading.later_extras);
        Ok(Flow::Read(Read { values: reading.values, extras }))
    }

    pub(super) fn check_required(&self, reading: &Reading) -> Result<(), Refused> {
        let options = self.options.iter().enumerate().filter(|(index, option)| option.required && !reading.seen.contains(&Slot::Option(*index))).map(|(_, option)| option.display());
        let positionals = self
            .command
            .positionals
            .iter()
            .enumerate()
            .filter(|(index, positional)| matches!(positional.count, Count::One | Count::AtLeastOne) && !reading.seen.contains(&Slot::Positional(*index)))
            .map(|(_, positional)| positional.display().to_string());
        let missing: Vec<String> = options.chain(positionals).collect();
        if !missing.is_empty() {
            return Err(self.refuse(format!("the following arguments are required: {}", missing.join(", "))));
        }
        for group in self.command.exclusive.iter().filter(|group| group.required) {
            let members: Vec<usize> = group.dests.iter().filter_map(|dest| self.options.iter().position(|option| option.dest == *dest)).collect();
            if !members.iter().any(|index| reading.given.contains(&Slot::Option(*index))) {
                let names: Vec<String> = members.iter().filter(|index| !self.options[**index].hidden).map(|index| self.options[*index].display()).collect();
                return Err(self.refuse(format!("one of the arguments {} is required", names.join(" "))));
            }
        }
        Ok(())
    }
}
