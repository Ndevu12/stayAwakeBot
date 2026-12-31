//! Plan, strip and apply remediation changes and write recoveries, given as JSON lines. Used to
//! compare with `main`.

use std::io::{self, BufRead};
use std::path::{Path, PathBuf};

use saw_act::remediation::changes::{
    Applying, Change, ChangeAction, GitignoreMarkers, TextRepair, ensure_ignored, is_auto_fixable, plan, remove_paths, remove_residual, repair_for,
    rollback_path, strip_settings_autorun,
};
use saw_act::remediation::oracle::{ContentJudge, still_condemned};
use saw_act::remediation::{LoaderFingerprints, Recovery, Suggested, apply_recovery, apply_suggested};
use saw_detect::signatures::Signature;
use saw_model::finding::{Finding, Severity};
use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;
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

/// A path given as one character per byte, read as main reads a name that is not UTF-8.
fn exact_path(given: &str) -> SurrogateText {
    decoded(&given.chars().map(|ch| ch as u8).collect::<Vec<u8>>())
}

/// A path written as one character per byte of its name.
fn shown_path(path: &SurrogateText) -> String {
    encoded(path).unwrap_or_default().into_iter().map(char::from).collect()
}

fn paths(request: &Value, key: &str) -> Vec<SurrogateText> {
    request[key].as_array().into_iter().flatten().filter_map(Value::as_str).map(exact_path).collect()
}

fn finding(asked: &Value) -> Finding {
    Finding {
        signature_id: "probe".into(), category: "probe".into(), severity: Severity::High, path: exact_path(text(asked, "path")),
        description: text(asked, "description").into(), remediation: serde_json::from_value(asked["remediation"].clone()).unwrap(), line: None,
        evidence: None, vector: None, confidence: serde_json::from_value(asked["confidence"].clone()).unwrap(), related_paths: Vec::new(),
        payload_paths: Vec::new(), commit_sha: None, refs: Vec::new(), composed_evidence: false, advisory_only: false, fix_advice: None,
        fixed_version: None, dependency_state: None, fix_command: None, package: None, package_name: None, reference: None, also_reads: Vec::new(),
        went_in: None, pre_existing: None, outside_checked_out_history: false, matched_text: None,
        test: false,
        dated_with: Vec::new(),
        only_in_git: false,
    }
}

fn change_json(change: &Change) -> Value {
    json!([change.action.name(), shown_path(&change.path), change.detail])
}

fn change_of(asked: &Value) -> Change {
    let action = match asked[0].as_str() {
        Some("remove") => ChangeAction::Remove,
        Some("strip-gitignore") => ChangeAction::StripGitignore,
        _ => ChangeAction::StripSettings,
    };
    Change { action, path: exact_path(asked[1].as_str().unwrap_or_default()), detail: asked[2].as_str().unwrap_or_default().into() }
}

fn shown<T: Into<Value>, E: ToString>(found: Result<T, E>) -> Value {
    found.map(Into::into).unwrap_or_else(|why| json!({"error": why.to_string()}))
}

fn planning(request: &Value) -> Value {
    let findings: Vec<Finding> = request["findings"].as_array().into_iter().flatten().map(finding).collect();
    json!({
        "auto": findings.iter().map(is_auto_fixable).collect::<Vec<bool>>(),
        "repairs": findings.iter().map(|it| repair_for(it).as_ref().map(change_json)).collect::<Vec<Option<Value>>>(),
        "plan": plan(&findings).iter().map(change_json).collect::<Vec<Value>>(),
    })
}

fn texts(request: &Value, markers: &GitignoreMarkers) -> Value {
    let work = text(request, "work");
    let settings = TextRepair::Settings;
    let gitignore = TextRepair::Gitignore(markers);
    json!({
        "settings": shown(strip_settings_autorun(work)),
        "gitignore": shown(markers.strip(work)),
        "settings_repair": shown(settings.repair(work).map(|it| json!(it))),
        "gitignore_repair": shown(gitignore.repair(work).map(|it| json!(it))),
        "proves": shown(settings.repair(work).and_then(|it| settings.proves(work, it.as_deref().unwrap_or(work))).map(|it| json!(it))),
        "remove_has_repair": TextRepair::for_action(ChangeAction::Remove, markers).is_some(),
    })
}

fn applying(request: &Value, root: &Path, markers: &GitignoreMarkers) -> Value {
    let changes: Vec<Change> = request["changes"].as_array().into_iter().flatten().map(change_of).collect();
    let rollback = request["rollback"].as_bool().unwrap_or(false).then(|| rollback_path(root));
    let condemned = |path: &SurrogateText| still_condemned(root, path, &MarkedContent).to_string();
    let judged: &dyn Fn(&SurrogateText) -> String = &condemned;
    let applier = Applying { root, rollback: rollback.as_deref(), gitignore_markers: markers, condemned: request["condemned"].as_bool().unwrap_or(false).then_some(judged) };
    let mut skipped = Vec::new();
    let applied = applier.apply(&changes, &mut |path, reason| skipped.push(json!([shown_path(path), reason])));
    json!({"applied": shown(applied.map(|it| json!(it.iter().map(change_json).collect::<Vec<Value>>()))), "skipped": skipped})
}

fn writing_back(request: &Value, root: &Path, fingerprints: &LoaderFingerprints) -> Value {
    let rollback = rollback_path(root);
    let (path, clean) = (exact_path(text(request, "path")), text(request, "clean").to_string());
    let written = if text(request, "kind") == "recovery" {
        let recovery = Recovery { path, clean_rev: "c".into(), label: "l".into(), diff: String::new(), clean_text: clean, excised: request["excised"].as_bool().unwrap_or(false) };
        apply_recovery(root, &recovery, &rollback, fingerprints)
    } else {
        let suggested = Suggested {
            path, signature_id: "s".into(), reason: "r".into(), action: "a".into(), diff: String::new(), excised_text: clean, line: None,
            apply_mode: text(request, "apply_mode").into(),
        };
        apply_suggested(root, &suggested, &rollback, fingerprints)
    };
    shown(written)
}

fn main() {
    let signatures: Vec<Signature> = saw_engine::policy::packaged_signatures().unwrap().every_signature().into_iter().cloned().collect();
    let fingerprints = LoaderFingerprints::new(&signatures).unwrap();
    let markers = GitignoreMarkers::new(&signatures).unwrap();
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.unwrap()).unwrap();
        let root = PathBuf::from(text(&request, "repo"));
        let answer = match text(&request, "ask") {
            "plan" => planning(&request),
            "texts" => texts(&request, &markers),
            "apply" => applying(&request, &root, &markers),
            "ensure_ignored" => shown(ensure_ignored(&root)),
            "remove_paths" => shown(remove_paths(&root, &paths(&request, "paths"), &rollback_path(&root), "gone").map(|it| json!(it.iter().map(change_json).collect::<Vec<Value>>()))),
            "remove_residual" => {
                let findings: Vec<Finding> = request["paths"].as_array().into_iter().flatten().map(|path| finding(&json!({"path": path, "remediation": "manual", "confidence": "confirmed"}))).collect();
                shown(remove_residual(&root, &findings, &rollback_path(&root)).map(|it| json!(it.iter().map(change_json).collect::<Vec<Value>>())))
            }
            "write_back" => writing_back(&request, &root, &fingerprints),
            other => json!({"error": format!("unknown question {other}")}),
        };
        println!("{answer}");
    }
}
