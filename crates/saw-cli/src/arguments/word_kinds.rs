//! Matches how many words each argument takes, as argparse matches its argument patterns.
//!
//! A command line is first written as one letter per word: `A` for an argument, `O` for an option
//! and `-` for the `--` marker. Each argument takes a run of those letters.

/// One step of an argument's pattern: exactly one letter, or as many as possible of a set.
#[derive(Debug, Clone, Copy)]
pub enum Step {
    Exactly(char),
    AnyRunOf(&'static str),
}

const MARKERS: Step = Step::AnyRunOf("-");

/// The pattern of a positional argument that takes one word.
pub const ONE: &[Step] = &[MARKERS, Step::Exactly('A'), MARKERS];
/// The pattern of a positional argument that takes any number of words.
pub const ANY_NUMBER: &[Step] = &[MARKERS, Step::AnyRunOf("A-")];
/// The pattern of a positional argument that takes at least one word.
pub const AT_LEAST_ONE: &[Step] = &[MARKERS, Step::Exactly('A'), Step::AnyRunOf("A-")];
/// The pattern of a positional argument that takes every word left.
pub const REST: &[Step] = &[Step::AnyRunOf("AO-")];
/// The pattern of a subcommand: its name, then every word left.
pub const SUBCOMMAND: &[Step] = &[MARKERS, Step::Exactly('A'), Step::AnyRunOf("AO-")];

/// Match arguments' patterns, one after another, from the start of a command line's letters,
/// preferring the longest run at each step as argparse does. Takes the patterns and the letters.
/// Returns how many letters each argument took, or none when they cannot all match.
pub fn match_in_order(patterns: &[&[Step]], letters: &[char]) -> Option<Vec<usize>> {
    let mut ends = Vec::new();
    if matched(patterns, 0, 0, letters, 0, &mut ends) {
        let mut start = 0;
        return Some(
            ends.into_iter()
                .map(|end| {
                    let taken = end - start;
                    start = end;
                    taken
                })
                .collect(),
        );
    }
    None
}

fn matched(patterns: &[&[Step]], pattern: usize, step: usize, letters: &[char], at: usize, ends: &mut Vec<usize>) -> bool {
    let Some(steps) = patterns.get(pattern) else { return true };
    let Some(current) = steps.get(step) else {
        ends.push(at);
        if matched(patterns, pattern + 1, 0, letters, at, ends) {
            return true;
        }
        ends.pop();
        return false;
    };
    match *current {
        Step::Exactly(letter) => letters.get(at) == Some(&letter) && matched(patterns, pattern, step + 1, letters, at + 1, ends),
        Step::AnyRunOf(set) => {
            let run = letters[at..].iter().take_while(|letter| set.contains(**letter)).count();
            (0..=run).rev().any(|taken| matched(patterns, pattern, step + 1, letters, at + taken, ends))
        }
    }
}
