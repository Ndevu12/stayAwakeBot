//! Recognises option words and takes what each option is given, as argparse does.

use super::{Flow, Level, Match, Reading, Slot};
use crate::arguments::quoting::python_quoted;
use crate::arguments::{Refused, Takes};

fn is_negative_number(word: &str) -> bool {
    let mut chars = word.chars();
    if chars.next() != Some('-') {
        return false;
    }
    let mut next = chars.next();
    if next == Some('.') {
        next = chars.next();
    }
    next.is_some_and(|c| c.is_ascii_digit())
}

impl Level<'_> {
    pub(super) fn exact(&self, name: &str) -> Option<usize> {
        self.options.iter().position(|option| option.names.contains(&name))
    }

    pub(super) fn option_tuples(&self, word: &str) -> Vec<Match> {
        let mut found = Vec::new();
        let (prefix, separator, explicit) = match word.split_once('=') {
            Some((prefix, explicit)) => (prefix, Some("=".to_string()), Some(explicit.to_string())),
            None => (word, None, None),
        };
        let mut chars = word.chars();
        chars.next();
        let double_dash = chars.next() == Some('-');
        let short_prefix: String = word.chars().take(2).collect();
        let short_explicit: String = word.chars().skip(2).collect();
        for (index, option) in self.options.iter().enumerate() {
            for name in option.names {
                if !double_dash && *name == short_prefix {
                    found.push(Match { option: Some(index), name: name.to_string(), separator: Some(String::new()), explicit: Some(short_explicit.clone()) });
                } else if name.starts_with(prefix) {
                    found.push(Match { option: Some(index), name: name.to_string(), separator: separator.clone(), explicit: explicit.clone() });
                }
            }
        }
        found
    }

    pub(super) fn parse_optional(&self, word: &str) -> Option<Vec<Match>> {
        if !word.starts_with('-') {
            return None;
        }
        if let Some(index) = self.exact(word) {
            return Some(vec![Match { option: Some(index), name: word.to_string(), separator: None, explicit: None }]);
        }
        if word.chars().count() == 1 {
            return None;
        }
        if let Some((head, explicit)) = word.split_once('=') {
            if let Some(index) = self.exact(head) {
                return Some(vec![Match { option: Some(index), name: head.to_string(), separator: Some("=".into()), explicit: Some(explicit.to_string()) }]);
            }
        }
        let tuples = self.option_tuples(word);
        if !tuples.is_empty() {
            return Some(tuples);
        }
        if is_negative_number(word) || word.contains(' ') {
            return None;
        }
        Some(vec![Match { option: None, name: word.to_string(), separator: None, explicit: None }])
    }

    pub(super) fn consume_optional(&self, reading: &mut Reading, start: usize, path: &mut Vec<String>) -> Result<Flow<usize>, Refused> {
        let found = &reading.matches[&start];
        if found.len() > 1 {
            let names: Vec<&str> = found.iter().map(|each| each.name.as_str()).collect();
            return Err(self.refuse(format!("ambiguous option: {} could match {}", reading.argv[start], names.join(", "))));
        }
        let Match { mut option, mut name, mut separator, mut explicit } = found[0].clone();
        let mut taken: Vec<(usize, Vec<String>)> = Vec::new();
        let stop;
        loop {
            let Some(index) = option else {
                reading.extras.push(reading.argv[start].clone());
                return Ok(Flow::Read(start + 1));
            };
            let takes_value = self.options[index].takes != Takes::Flag;
            if let Some(argument) = explicit.clone() {
                let single_dash = name.chars().nth(1) != Some('-');
                if !takes_value && single_dash && !argument.is_empty() {
                    if separator.as_deref().is_some_and(|text| !text.is_empty()) || argument.starts_with('-') {
                        return Err(self.refuse_argument(Slot::Option(index), format!("ignored explicit argument {}", python_quoted(&argument))));
                    }
                    taken.push((index, Vec::new()));
                    let mut rest = argument.chars();
                    let letter = rest.next().unwrap_or_default();
                    let rest: String = rest.collect();
                    name = format!("-{letter}");
                    match self.exact(&name) {
                        Some(next) => {
                            option = Some(next);
                            if rest.is_empty() {
                                separator = None;
                                explicit = None;
                            } else if let Some(after) = rest.strip_prefix('=') {
                                separator = Some("=".into());
                                explicit = Some(after.to_string());
                            } else {
                                separator = Some(String::new());
                                explicit = Some(rest);
                            }
                        }
                        None => {
                            reading.extras.push(format!("-{argument}"));
                            stop = start + 1;
                            break;
                        }
                    }
                } else if takes_value {
                    stop = start + 1;
                    taken.push((index, vec![argument]));
                    break;
                } else {
                    return Err(self.refuse_argument(Slot::Option(index), format!("ignored explicit argument {}", python_quoted(&argument))));
                }
            } else {
                let count = usize::from(takes_value);
                if takes_value && reading.pattern.get(start + 1) != Some(&'A') {
                    return Err(self.refuse_argument(Slot::Option(index), "expected one argument".into()));
                }
                stop = start + 1 + count;
                taken.push((index, reading.argv[start + 1..stop].to_vec()));
                break;
            }
        }
        for (index, arguments) in taken {
            if let Flow::Done(outcome) = self.take(reading, Slot::Option(index), arguments, path)? {
                return Ok(Flow::Done(outcome));
            }
        }
        Ok(Flow::Read(stop))
    }
}
