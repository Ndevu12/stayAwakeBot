//! Answers pattern requests read one per line in JSON: compiles each pattern and reports, in
//! characters, what `search` and `match` find from each start, what `finditer` finds, and the most
//! steps one search took.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use serde_json::{Value as Json, json};

use saw_detect::patterns::{Anchor, Found, Pattern, PatternError, step_budget};

/// Converts byte positions of a text to character positions and back.
struct Positions {
    boundaries: Vec<usize>,
}

impl Positions {
    fn of(text: &str) -> Positions {
        Positions { boundaries: text.char_indices().map(|(at, _)| at).chain([text.len()]).collect() }
    }

    fn chars(&self, byte: usize) -> usize {
        self.boundaries.partition_point(|at| *at < byte)
    }

    fn byte(&self, chars: usize) -> usize {
        self.boundaries.get(chars).copied().unwrap_or_else(|| self.boundaries.last().copied().unwrap_or(0))
    }
}

fn found_answer(pattern: &Pattern, found: &Found, positions: &Positions) -> Json {
    let groups: Vec<Json> = (1..=pattern.group_count()).map(|number| found.group(number).map_or(Json::Null, |group| json!(group))).collect();
    json!({"span": [positions.chars(found.start()), positions.chars(found.end())], "text": found.as_str(), "groups": groups})
}

fn error_answer(error: &PatternError) -> Json {
    match error {
        PatternError::Invalid(why) => json!({"error": "invalid", "why": why}),
        PatternError::Unsupported(why) => json!({"error": "unsupported", "why": why}),
        PatternError::Exhausted(why) => json!({"error": "exhausted", "why": why}),
    }
}

fn answers(pattern: &Pattern, text: &str, starts: &[usize], modes: &[&str]) -> Result<Json, PatternError> {
    let positions = Positions::of(text);
    let mut answer = json!({"steps": 0});
    let mut most = 0;
    for (mode, anchor) in [("search", Anchor::Search), ("match", Anchor::Match), ("fullmatch", Anchor::FullMatch)] {
        if !modes.contains(&mode) {
            continue;
        }
        let mut found = Vec::new();
        for start in starts {
            let searched = pattern.run(text, positions.byte(*start), anchor, step_budget(text))?;
            most = most.max(searched.steps);
            found.push(searched.found.map_or(Json::Null, |found| found_answer(pattern, &found, &positions)));
        }
        answer[mode] = Json::Array(found);
    }
    if modes.contains(&"finditer") {
        answer["finditer"] = Json::Array(pattern.find_all(text)?.iter().map(|found| found_answer(pattern, found, &positions)).collect());
    }
    answer["steps"] = json!(most);
    Ok(answer)
}

fn main() {
    let mut out = io::stdout().lock();
    let mut cache: HashMap<(String, bool), Result<Pattern, PatternError>> = HashMap::new();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let ignore_case = request["ignore_case"].as_bool() == Some(true);
        let text = request["text"].as_str().unwrap_or_default();
        let starts: Vec<usize> = request["starts"].as_array().into_iter().flatten().filter_map(Json::as_u64).map(|start| start as usize).collect();
        let modes: Vec<&str> = request["modes"].as_array().into_iter().flatten().filter_map(Json::as_str).collect();
        let sources = request["patterns"].as_array().into_iter().flatten().filter_map(Json::as_str);
        let answer: Vec<Json> = sources
            .map(|source| {
                let compiled = cache
                    .entry((source.to_string(), ignore_case))
                    .or_insert_with(|| if ignore_case { Pattern::ignoring_case(source) } else { Pattern::new(source) });
                match compiled {
                    Ok(pattern) => answers(pattern, text, &starts, &modes).unwrap_or_else(|error| error_answer(&error)),
                    Err(error) => error_answer(error),
                }
            })
            .collect();
        let _ = writeln!(out, "{}", Json::Array(answer));
    }
}
