//! Answers requests read one per line in JSON: loads the signatures and runs the matchers over the
//! files a request names.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::Path;

use serde_json::{Value as Json, json};

use saw_detect::matchers::content::{ContentMatcher, Corroborators};
use saw_detect::matchers::destructive::{DestructiveMatcher, WipeVerdict};
use saw_detect::matchers::filename::FilenameMatcher;
use saw_detect::matchers::heuristic::HeuristicMatcher;
use saw_detect::matchers::npm_manifest::NpmManifestMatcher;
use saw_detect::matchers::obfuscation::ObfuscationMatcher;
use saw_detect::matchers::structural::StructuralMatcher;
use saw_detect::matchers::symlink::{LinkOnDisk, Links, SymlinkMatcher};
use saw_detect::matchers::task_package_script::TaskPackageScriptMatcher;
use saw_detect::matchers::workflow::WorkflowMatcher;
use saw_detect::matchers::{Matcher, Target};
use saw_detect::signatures::load_signatures;

struct Snapshot {
    files: Vec<String>,
    texts: BTreeMap<String, Option<String>>,
    windows: BTreeMap<String, Vec<(u64, String)>>,
    bytes: BTreeMap<(String, usize), Vec<u8>>,
    scan_build_outputs: bool,
    links: Links,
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

    fn links(&self) -> Links {
        self.links.clone()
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

fn stand_in_dependency_cache(resolved: &str) -> bool {
    resolved.split('/').any(|part| part == "dependency-cache")
}

fn texts(value: &Json) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|text| text.as_str().map(String::from)).collect()
}

fn links(request: &Json) -> Links {
    let links = &request["links"];
    if links["unresolved"].as_bool() == Some(true) {
        return Links::RootUnresolved;
    }
    if let Some(stored) = links["stored"].as_object() {
        return Links::Stored(stored.iter().map(|(path, raws)| (path.clone(), texts(raws))).collect());
    }
    let on_disk = links["links"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|link| LinkOnDisk {
            path: link[0].as_str().unwrap_or_default().to_string(),
            target: link[1].as_str().unwrap_or_default().to_string(),
            resolved: link[2].as_str().unwrap_or_default().to_string(),
            names_folder: link[3].as_bool() == Some(true),
            name_left_out: link[4].as_bool() == Some(true),
        })
        .collect();
    Links::OnDisk { root: links["root"].as_str().unwrap_or_default().to_string(), runs_from: texts(&links["runs_from"]), links: on_disk }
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
    Snapshot { files, texts, windows, bytes, scan_build_outputs: request["scan_build_outputs"].as_bool() == Some(true), links: links(request) }
}

fn scan_answer(request: &Json) -> Json {
    let path = request["signatures"].as_str().map(Path::new);
    let signatures = match load_signatures(path) {
        Ok(signatures) => signatures,
        Err(error) => return json!({"error": error.0}),
    };
    let exec_sink = request["exec_sink"].as_bool() == Some(true);
    let corroborators = || Corroborators::new(Box::new(move |_| exec_sink));
    let every: Vec<_> = signatures.every_signature().into_iter().cloned().collect();
    let name = request["matcher"].as_str().unwrap_or_default();
    let matcher: Box<dyn Matcher> = match name {
        "content" => Box::new(ContentMatcher::new(corroborators())),
        "filename" => Box::new(FilenameMatcher),
        "npm-manifest" => Box::new(NpmManifestMatcher),
        "destructive" => Box::new(DestructiveMatcher::new(Box::new(stand_in_wipe), request["ephemeral_runner"].as_bool() == Some(true))),
        "obfuscation" => Box::new(ObfuscationMatcher::new(Box::new(stand_in_analysis), corroborators(), every)),
        "heuristic" => Box::new(HeuristicMatcher::new(Box::new(stand_in_analysis), corroborators(), every)),
        "symlink" => Box::new(SymlinkMatcher::new(Box::new(stand_in_dependency_cache))),
        "task-package-script" => Box::new(TaskPackageScriptMatcher::new(corroborators(), every)),
        "workflow-yaml" => Box::new(WorkflowMatcher),
        "structural-json" => Box::new(StructuralMatcher::new(corroborators(), every)),
        other => return json!({"error": format!("no matcher {other}")}),
    };
    let served: Vec<_> = signatures.for_matcher(name).to_vec();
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
            let groups: Vec<(&String, Vec<&saw_utils::data_value::Value>)> =
                signatures.groups().iter().map(|(matcher, group)| (matcher, group.iter().map(|signature| signature.fields()).collect())).collect();
            serde_json::to_string(&groups).map_or(Json::Null, Json::String)
        }
        Err(error) => json!({"error": error.0}),
    }
}

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let answer = match request["kind"].as_str() {
            Some("scan") => scan_answer(&request),
            Some("signatures") => signatures_answer(&request),
            _ => json!({"error": "unknown request"}),
        };
        let _ = writeln!(out, "{answer}");
    }
}
