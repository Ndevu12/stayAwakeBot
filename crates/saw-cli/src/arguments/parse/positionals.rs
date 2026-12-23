//! Hands the argument words between options to the positional arguments, as argparse does.

use saw_utils::encodings::surrogate_text::SurrogateText;

use super::{Flow, Level, Reading, Slot};
use crate::arguments::word_kinds::{self, Step};
use crate::arguments::{Count, Positional, Refused, Value};

fn slot_steps(slot: Slot, level: &Level) -> &'static [Step] {
    match slot {
        Slot::Option(_) => &[],
        Slot::Subcommands => word_kinds::SUBCOMMAND,
        Slot::Positional(index) => match level.command.positionals[index].count {
            Count::One => word_kinds::ONE,
            Count::AnyNumber => word_kinds::ANY_NUMBER,
            Count::AtLeastOne => word_kinds::AT_LEAST_ONE,
            Count::Rest => word_kinds::REST,
        },
    }
}

impl Level<'_> {
    pub(super) fn match_partial(&self, slots: &[Slot], letters: &[char]) -> Vec<usize> {
        for end in (1..=slots.len()).rev() {
            let patterns: Vec<&[Step]> = slots[..end].iter().map(|slot| slot_steps(*slot, self)).collect();
            if let Some(mut lengths) = word_kinds::match_in_order(&patterns, letters) {
                let matched: usize = lengths.iter().sum();
                if letters.get(matched) == Some(&'O') {
                    while lengths.last() == Some(&0) {
                        lengths.pop();
                    }
                }
                return lengths;
            }
        }
        Vec::new()
    }

    pub(super) fn consume_positionals(&self, reading: &mut Reading, mut start: usize, path: &mut Vec<String>) -> Result<Flow<usize>, Refused> {
        let left = &self.slots[reading.next_slot..];
        let counts = self.match_partial(left, &reading.pattern[start..]);
        reading.next_slot += counts.len();
        for (slot, count) in left.iter().zip(counts) {
            let mut arguments = reading.argv[start..start + count].to_vec();
            let span_has_marker = reading.pattern[start..start + count].contains(&'-');
            match slot {
                Slot::Subcommands => {
                    if reading.pattern.get(start) == Some(&'-') {
                        arguments.remove(0);
                    }
                }
                Slot::Positional(index) if self.command.positionals[*index].count == Count::Rest => {}
                _ => {
                    if span_has_marker {
                        if let Some(marker) = arguments.iter().position(|word| word.view().is("--")) {
                            arguments.remove(marker);
                        }
                    }
                }
            }
            start += count;
            if let Flow::Done(outcome) = self.take(reading, *slot, arguments, path)? {
                return Ok(Flow::Done(outcome));
            }
        }
        Ok(Flow::Read(start))
    }

    pub(super) fn positional_value(&self, slot: Slot, positional: &Positional, arguments: &[SurrogateText]) -> Result<Value, Refused> {
        if positional.names_paths {
            return Ok(Value::Paths(arguments.to_vec()));
        }
        match positional.count {
            Count::One if arguments.len() == 1 => self.convert_one(slot, &arguments[0], None, positional.choices),
            count => {
                let choices = if count == Count::Rest { &[] } else { positional.choices };
                for word in arguments {
                    self.convert_one(slot, word, None, choices)?;
                }
                Ok(Value::List(arguments.iter().filter_map(SurrogateText::as_str).map(String::from).collect()))
            }
        }
    }
}
