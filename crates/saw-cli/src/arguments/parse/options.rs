//! Recognises option words and takes what each option is given, as argparse does.

use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
use saw_utils::text_forms::quoted_code_points;

use super::{Flow, Level, Match, Reading, Slot, escaped};
use crate::arguments::{Refused, Takes};

fn is_negative_number(word: SurrogateStr<'_>) -> bool {
    let Some(rest) = word.strip_prefix("-") else { return false };
    let digits = rest.strip_prefix(".").unwrap_or(rest);
    digits.points().next().and_then(char::from_u32).is_some_and(|first| first.is_ascii_digit())
}

impl Level<'_> {
    pub(super) fn exact(&self, name: &str) -> Option<usize> {
        self.options.iter().position(|option| option.names.contains(&name))
    }

    pub(super) fn option_tuples(&self, word: SurrogateStr<'_>) -> Vec<Match> {
        let mut found = Vec::new();
        let (prefix, explicit) = word.split_once('=').map_or((word, None), |(prefix, explicit)| (prefix, Some(explicit.to_text())));
        let prefix = prefix.to_text();
        let separator = explicit.as_ref().map(|_| "=".to_string());
        let points: Vec<u32> = word.points().collect();
        let double_dash = points.get(1) == Some(&u32::from('-'));
        let (short_prefix, short_explicit) = points.split_at(points.len().min(2));
        let (short_prefix, short_explicit) = (SurrogateText::from_code_points(short_prefix.to_vec()), SurrogateText::from_code_points(short_explicit.to_vec()));
        for (index, option) in self.options.iter().enumerate() {
            for name in option.names {
                if !double_dash && short_prefix.view().is(name) {
                    found.push(Match { option: Some(index), name: name.to_string(), separator: Some(String::new()), explicit: Some(short_explicit.clone()) });
                } else if prefix.as_str().is_some_and(|prefix| name.starts_with(prefix)) {
                    found.push(Match { option: Some(index), name: name.to_string(), separator: separator.clone(), explicit: explicit.clone() });
                }
            }
        }
        found
    }

    pub(super) fn parse_optional(&self, word: SurrogateStr<'_>) -> Option<Vec<Match>> {
        if !word.starts_with("-") {
            return None;
        }
        let matched = |name: SurrogateStr<'_>, separator: Option<String>, explicit: Option<SurrogateText>| {
            let name = name.to_text();
            let name = name.as_str()?;
            Some(vec![Match { option: Some(self.exact(name)?), name: name.to_string(), separator, explicit }])
        };
        if let Some(found) = matched(word, None, None) {
            return Some(found);
        }
        if word.point_count() == 1 {
            return None;
        }
        if let Some(found) = word.split_once('=').and_then(|(head, explicit)| matched(head, Some("=".into()), Some(explicit.to_text()))) {
            return Some(found);
        }
        let tuples = self.option_tuples(word);
        if !tuples.is_empty() {
            return Some(tuples);
        }
        if is_negative_number(word) || word.contains(' ') {
            return None;
        }
        Some(vec![Match { option: None, name: String::new(), separator: None, explicit: None }])
    }

    pub(super) fn consume_optional(&self, reading: &mut Reading, start: usize, path: &mut Vec<String>) -> Result<Flow<usize>, Refused> {
        let found = &reading.matches[&start];
        if found.len() > 1 {
            let names: Vec<&str> = found.iter().map(|each| each.name.as_str()).collect();
            return Err(self.refuse(format!("ambiguous option: {} could match {}", escaped(&reading.argv[start]), names.join(", "))));
        }
        let Match { mut option, mut name, mut separator, mut explicit } = found[0].clone();
        let mut taken: Vec<(usize, Vec<SurrogateText>)> = Vec::new();
        let stop;
        loop {
            let Some(index) = option else {
                reading.extras.push(reading.argv[start].clone());
                return Ok(Flow::Read(start + 1));
            };
            let takes_value = self.options[index].takes != Takes::Flag;
            if let Some(argument) = explicit.clone() {
                let single_dash = name.chars().nth(1) != Some('-');
                if !takes_value && single_dash && !argument.view().is_empty() {
                    if separator.as_deref().is_some_and(|text| !text.is_empty()) || argument.view().starts_with("-") {
                        return Err(self.refuse_argument(Slot::Option(index), format!("ignored explicit argument {}", quoted_code_points(&argument.code_points()))));
                    }
                    taken.push((index, Vec::new()));
                    let points = argument.code_points();
                    let rest = SurrogateText::from_code_points(points[1..].to_vec());
                    name = SurrogateText::from_code_points(vec![u32::from('-'), points[0]]).with_surrogates_replaced();
                    match self.exact(&name) {
                        Some(next) => {
                            option = Some(next);
                            if rest.view().is_empty() {
                                separator = None;
                                explicit = None;
                            } else if let Some(after) = rest.view().strip_prefix("=") {
                                separator = Some("=".into());
                                explicit = Some(after.to_text());
                            } else {
                                separator = Some(String::new());
                                explicit = Some(rest);
                            }
                        }
                        None => {
                            reading.extras.push(SurrogateText::surrounded("-", &argument, ""));
                            stop = start + 1;
                            break;
                        }
                    }
                } else if takes_value {
                    stop = start + 1;
                    taken.push((index, vec![argument]));
                    break;
                } else {
                    return Err(self.refuse_argument(Slot::Option(index), format!("ignored explicit argument {}", quoted_code_points(&argument.code_points()))));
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
