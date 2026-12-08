//! Answers requests read one per line in JSON: loads the signatures, searches with patterns and runs
//! the matchers over the files a request names.

use std::collections::{BTreeMap, HashMap};
use std::io::{self, BufRead, Write};
use std::path::Path;

use serde_json::{Value as Json, json};

use saw_detect::matchers::content::{ContentMatcher, Corroborators};
use saw_detect::matchers::destructive::{DestructiveMatcher, WipeVerdict};
use saw_detect::matchers::filename::FilenameMatcher;
use saw_detect::matchers::heuristic::HeuristicMatcher;
use saw_detect::matchers::npm_manifest::NpmManifestMatcher;
use saw_detect::matchers::obfuscation::ObfuscationMatcher;
use saw_detect::matchers::{Matcher, Target};
use saw_detect::patterns::{Pattern, PatternError};
use saw_detect::signatures::load_signatures;

struct Snapshot {
    files: Vec<String>,
    texts: BTreeMap<String, Option<String>>,
    windows: BTreeMap<String, Vec<(u64, String)>>,
    bytes: BTreeMap<(String, usize), Vec<u8>>,
    scan_build_outputs: bool,
}

impl Target for Snapshot {
    fn files(&self) -> Vec<String> {
        self.files.clone()
    }

    fn read_text(&self, path: &str) -> Option<String> {
        self.texts.get(path).cloned().flatten()
    }

    fn source_windows(&self, path: &str) -> Vec<(u64, String)> {
        self.windows.get(path).cloned().unwrap_or_default()
    }

    fn read_bytes(&self, path: &str, limit: Option<usize>) -> Option<Vec<u8>> {
        self.bytes.get(&(path.to_string(), limit.unwrap_or(0))).cloned()
    }

    fn scan_build_outputs(&self) -> bool {
        self.scan_build_outputs
    }
}

fn stand_in_wipe(text: &str) -> Option<WipeVerdict> {
    if text.contains("WIPE-SECURE") {
        return Some(WipeVerdict { secure: true, reason: "stand-in secure wipe".to_string() });
    }
    text.contains("WIPE").then(|| WipeVerdict { secure: false, reason: "stand-in wipe".to_string() })
}

fn stand_in_analysis(text: &str, ext: &str, constructs_only: bool) -> Option<String> {
    let constructs_only = if constructs_only { "True" } else { "False" };
    text.contains("PACKED").then(|| format!("stand-in packed {ext} constructs_only={constructs_only}"))
}

fn chars_before(text: &str, at: usize) -> usize {
    text[..at].chars().count()
}

fn byte_at(text: &str, chars: usize) -> usize {
    text.char_indices().nth(chars).map_or(text.len(), |(at, _)| at)
}

fn compiled(cache: &mut HashMap<(String, bool), Result<Pattern, PatternError>>, source: &str, ignore_case: bool) -> Result<Pattern, PatternError> {
    cache
        .entry((source.to_string(), ignore_case))
        .or_insert_with(|| if ignore_case { Pattern::ignoring_case(source) } else { Pattern::new(source) })
        .clone()
}

fn search_answer(pattern: &Pattern, text: &str, start: usize) -> Json {
    let from = byte_at(text, start);
    let found = if from == 0 { pattern.search(text) } else { pattern.search_from(text, from) };
    match found {
        None => Json::Null,
        Some(found) => {
            let groups: Vec<Json> = (1..=pattern.group_count()).map(|number| found.group(number).map_or(Json::Null, |group| json!(group))).collect();
            json!({"span": [chars_before(text, found.start()), chars_before(text, found.end())], "text": found.as_str(), "groups": groups})
        }
    }
}

fn pattern_answer(request: &Json, cache: &mut HashMap<(String, bool), Result<Pattern, PatternError>>) -> Json {
    let ignore_case = request["ignore_case"].as_bool() == Some(true);
    let text = request["text"].as_str().unwrap_or_default();
    let starts: Vec<usize> = request["starts"].as_array().into_iter().flatten().filter_map(Json::as_u64).map(|start| start as usize).collect();
    let answers = request["patterns"].as_array().into_iter().flatten().filter_map(Json::as_str).map(|source| match compiled(cache, source, ignore_case) {
        Ok(pattern) => Json::Array(starts.iter().map(|start| search_answer(&pattern, text, *start)).collect()),
        Err(PatternError::Invalid(why)) => json!({"error": "invalid", "why": why}),
        Err(PatternError::Unsupported(why)) => json!({"error": "unsupported", "why": why}),
    });
    Json::Array(answers.collect())
}

fn snapshot(request: &Json) -> Snapshot {
    let files = request["files"].as_array().into_iter().flatten().filter_map(|path| path.as_str().map(String::from)).collect();
    let texts = request["texts"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(path, text)| (path.clone(), text.as_str().map(String::from)))
        .collect();
    let windows = request["windows"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(path, windows)| {
            let windows = windows
                .as_array()
                .into_iter()
                .flatten()
                .map(|window| (window[0].as_u64().unwrap_or(0), window[1].as_str().unwrap_or_default().to_string()))
                .collect();
            (path.clone(), windows)
        })
        .collect();
    let mut bytes = BTreeMap::new();
    for (path, reads) in request["bytes"].as_object().into_iter().flatten() {
        for (limit, hex) in reads.as_object().into_iter().flatten() {
            if let Some(hex) = hex.as_str() {
                let decoded = (0..hex.len() / 2).filter_map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).ok()).collect();
                bytes.insert((path.clone(), limit.parse().unwrap_or(0)), decoded);
            }
        }
    }
    Snapshot { files, texts, windows, bytes, scan_build_outputs: request["scan_build_outputs"].as_bool() == Some(true) }
}

fn scan_answer(request: &Json) -> Json {
    let path = request["signatures"].as_str().map(Path::new);
    let signatures = match load_signatures(path) {
        Ok(signatures) => signatures,
        Err(error) => return json!({"error": error.0}),
    };
    let exec_sink = request["exec_sink"].as_bool() == Some(true);
    let corroborators = || Corroborators::new(Box::new(move |_| exec_sink));
    let skipped: Vec<&str> = request["skip"].as_array().into_iter().flatten().filter_map(Json::as_str).collect();
    let every: Vec<_> = signatures.every_signature().into_iter().filter(|signature| !skipped.contains(&signature.id().as_str())).cloned().collect();
    let name = request["matcher"].as_str().unwrap_or_default();
    let matcher: Box<dyn Matcher> = match name {
        "content" => Box::new(ContentMatcher::new(corroborators())),
        "filename" => Box::new(FilenameMatcher),
        "npm-manifest" => Box::new(NpmManifestMatcher),
        "destructive" => Box::new(DestructiveMatcher::new(Box::new(stand_in_wipe), request["ephemeral_runner"].as_bool() == Some(true))),
        "obfuscation" => Box::new(ObfuscationMatcher::new(Box::new(stand_in_analysis), corroborators(), every)),
        "heuristic" => Box::new(HeuristicMatcher::new(Box::new(stand_in_analysis), corroborators(), every)),
        other => return json!({"error": format!("no matcher {other}")}),
    };
    let served: Vec<_> = signatures.for_matcher(name).iter().filter(|signature| !skipped.contains(&signature.id().as_str())).cloned().collect();
    match matcher.scan(&snapshot(request), &served) {
        Ok(findings) => Json::Array(
            findings
                .into_iter()
                .map(|found| {
                    let mut finding = serde_json::to_value(&found.finding).unwrap_or(Json::Null);
                    finding["matched_text"] = found.matched_text.map_or(Json::Null, Json::String);
                    finding
                })
                .collect(),
        ),
        Err(error) => json!({"error": error.to_string()}),
    }
}

fn signatures_answer(request: &Json) -> Json {
    match load_signatures(request["path"].as_str().map(Path::new)) {
        Ok(signatures) => {
            let groups: Vec<(&String, Vec<&saw_detect::data_value::Value>)> =
                signatures.groups().iter().map(|(matcher, group)| (matcher, group.iter().map(|signature| signature.fields()).collect())).collect();
            serde_json::to_string(&groups).map_or(Json::Null, Json::String)
        }
        Err(error) => json!({"error": error.0}),
    }
}

fn main() {
    let mut out = io::stdout().lock();
    let mut cache = HashMap::new();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let answer = match request["kind"].as_str() {
            Some("pattern") => pattern_answer(&request, &mut cache),
            Some("scan") => scan_answer(&request),
            Some("signatures") => signatures_answer(&request),
            _ => json!({"error": "unknown request"}),
        };
        let _ = writeln!(out, "{answer}");
    }
}
