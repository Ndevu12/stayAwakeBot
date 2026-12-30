//! Answer questions about choosing and proving a remediation, given as JSON lines. Used to compare
//! with `main`.

use std::io::{self, BufRead};
use std::path::{Path, PathBuf};

use saw_act::remediation::footprint::{carries_footprint, corrector_for, foreign_path, lines_beside_markers};
use saw_act::remediation::oracle::{ContentJudge, Survives, could_not_judge, still_condemned};
use saw_act::remediation::{
    LoaderFingerprints, RepositoryHistory, Remedy, carries_payload, classify_recovery, has_concealment_seam, is_concealment, is_packed_line, is_subsequence,
    line_is_pure_payload, recovery_diff, safe_to_recover, seam_strip,
};
use saw_detect::signatures::Signature;
use saw_git::history::GitRepo;
use saw_git::{Folders, Git};
use saw_model::finding::{Confidence, Finding, Remediation, Severity};
use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::writing::{Style, to_string};
use serde_json::{Value, json};

/// Confirms content holding `EVIL`, fails to scan content holding `BROKEN`.
struct MarkedContent;

impl ContentJudge for MarkedContent {
    fn confirms(&self, content: &[u8], _path: &str, is_symlink: bool) -> Option<String> {
        let has = |word: &[u8]| content.windows(word.len()).any(|part| part == word);
        if has(b"BROKEN") {
            return Some("scan-error".into());
        }
        has(b"EVIL").then(|| if is_symlink { "evil-link".into() } else { "evil".into() })
    }
}

fn text<'r>(request: &'r Value, key: &str) -> &'r str {
    request[key].as_str().unwrap_or_default()
}

fn finding(request: &Value) -> Finding {
    let remediation = if text(request, "remediation") == "remove-file" { Remediation::RemoveFile } else { Remediation::Manual };
    Finding {
        signature_id: text(request, "signature_id").into(), category: text(request, "category").into(), severity: Severity::High,
        path: decoded(&text(request, "path").chars().map(|ch| ch as u8).collect::<Vec<u8>>()), description: String::new(), remediation, line: request["line"].as_u64(), evidence: None, vector: None,
        confidence: Confidence::Confirmed, related_paths: Vec::new(), payload_paths: Vec::new(), commit_sha: None, refs: Vec::new(), composed_evidence: false,
        advisory_only: false, fix_advice: None, fixed_version: None, dependency_state: None, fix_command: None, package: None, package_name: None,
        reference: None, also_reads: Vec::new(), went_in: None, pre_existing: None, outside_checked_out_history: false, matched_text: None,
        test: false,
        dated_with: Vec::new(),
        only_in_git: false,
    }
}

/// Text written as one JSON string, lone surrogates escaped.
fn dumped(text: &SurrogateText) -> String {
    to_string(text, Style::LINE).unwrap_or_default()
}

fn remedy(found: &Remedy) -> Value {
    match found {
        Remedy::Recovery(it) => json!({"kind": "Recovery", "path": dumped(&it.path), "clean_rev": it.clean_rev, "label": it.label, "diff": it.diff, "clean_text": it.clean_text, "excised": it.excised}),
        Remedy::Manual(it) => json!({"kind": "Manual", "path": dumped(&it.path), "signature_id": it.signature_id, "reason": it.reason, "action": dumped(&it.action), "line": it.line}),
        Remedy::Suggested(it) => json!({"kind": "Suggested", "path": dumped(&it.path), "signature_id": it.signature_id, "reason": it.reason, "action": dumped(&it.action), "diff": it.diff,
                                         "excised_text": it.excised_text, "line": it.line, "apply_mode": it.apply_mode}),
    }
}

fn git(room: &Path) -> Git {
    let folders = Folders { empty_hooks: room.join("hooks"), neutral: room.join("neutral") };
    for folder in [&folders.empty_hooks, &folders.neutral] {
        std::fs::create_dir_all(folder).unwrap();
    }
    Git::new(folders, saw_platform::env::Environment::from_process().os_variables().clone())
}

fn gates(request: &Value, fingerprints: &LoaderFingerprints) -> Value {
    let (work, clean) = (text(request, "work"), text(request, "clean"));
    let shown = |found: Result<Value, String>| found.unwrap_or_else(|why| json!({"error": why}));
    let line = work.lines().next().unwrap_or_default();
    json!({
        "carries": shown(carries_payload(work, fingerprints).map(Value::from).map_err(|e| e.to_string())),
        "packed": is_packed_line(work),
        "pure": shown(line_is_pure_payload(work, fingerprints).map(Value::from).map_err(|e| e.to_string())),
        "first_line_pure": shown(line_is_pure_payload(line, fingerprints).map(Value::from).map_err(|e| e.to_string())),
        "seam": shown(seam_strip(work, ".js", fingerprints).map(|it| json!(it)).map_err(|e| e.to_string())),
        "has_seam": shown(has_concealment_seam(work, text(request, "path"), fingerprints).map(Value::from).map_err(|e| e.to_string())),
        "safe": shown(safe_to_recover(work, clean, fingerprints).map(Value::from).map_err(|e| e.to_string())),
        "diff": shown(recovery_diff(work, clean, fingerprints).map(Value::from).map_err(|e| e.to_string())),
        "subsequence": is_subsequence(clean, work),
        "concealment": work.chars().map(is_concealment).collect::<Vec<bool>>(),
    })
}

fn classify(request: &Value, fingerprints: &LoaderFingerprints, room: &Path) -> Value {
    let handle = git(room);
    let root = PathBuf::from(text(request, "repo"));
    let repo = GitRepo::new(&root, &handle, None);
    let history = RepositoryHistory { repo: &repo };
    match classify_recovery(&root, &history, &finding(request), fingerprints, request["merge_clean"].as_str()) {
        Ok(found) => remedy(&found),
        Err(why) => json!({"error": why.to_string()}),
    }
}

fn footprint(request: &Value, signatures: &[Signature]) -> Value {
    let asked = finding(request);
    let work = text(request, "work");
    let carries = carries_footprint(&asked, signatures).unwrap().map(|carries| carries(work).unwrap());
    let corrected = corrector_for(&asked, signatures).unwrap().map(|correct| correct(work).unwrap());
    json!({"foreign": foreign_path(&asked), "carries": carries, "corrected": corrected, "beside": lines_beside_markers(text(request, "path"))})
}

fn oracle(request: &Value, room: &Path) -> Value {
    let handle = git(room);
    let root = PathBuf::from(text(request, "repo"));
    let repo = GitRepo::new(&root, &handle, None);
    let survives = Survives::new(&repo, &MarkedContent);
    let paths: Vec<&str> = request["paths"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let in_tree: Vec<Value> = paths.iter().map(|path| json!(survives.check(text(request, "treeish"), &(*path).into()))).collect();
    let on_disk: Vec<&str> = paths.iter().map(|path| still_condemned(&root, &(*path).into(), &MarkedContent)).collect();
    let unjudged: Vec<bool> = ["read-error", "materialize-error", "scan-error", "evil"].iter().map(|it| could_not_judge(Some(it))).collect();
    json!({"in_tree": in_tree, "on_disk": on_disk, "unjudged": unjudged, "none_unjudged": could_not_judge(None)})
}

fn main() {
    let signatures: Vec<Signature> = saw_engine::policy::packaged_signatures().unwrap().every_signature().into_iter().cloned().collect();
    let fingerprints = LoaderFingerprints::new(&signatures).unwrap();
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let room = PathBuf::from(text(&request, "room"));
        let answer = match text(&request, "ask") {
            "gates" => gates(&request, &fingerprints),
            "classify" => classify(&request, &fingerprints, &room),
            "footprint" => footprint(&request, &signatures),
            "oracle" => oracle(&request, &room),
            other => json!({"error": format!("unknown question {other}")}),
        };
        println!("{answer}");
    }
}
