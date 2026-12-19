//! What `saw govern` tells the user about an update it held: the way through, the next steps, and
//! the findings the folder already had before it.

use std::path::{Path, PathBuf};

use saw_model::documents::govern::HeldDecision;
use saw_model::finding::{Confidence, Finding};
use saw_model::scan_report::ScanResult;
use saw_platform::os_text::os_text;
use saw_utils::data_value::Value;

pub const LET_IN: &str = "let-in";
pub const LEAVE_UNCHANGED: &str = "leave-unchanged";
pub const SUSPICIOUS: &str = "suspicious";
pub const INFECTED: &str = "infected";
/// The verdicts an update is held for.
pub const HELD_VERDICTS: [&str; 2] = [SUSPICIOUS, INFECTED];
const RECORDED_FINDING_FIELDS: [&str; 4] = ["signature_id", "severity", "path", "description"];

/// Set aside and give back the update's findings the folder already had: each not confirmed whose
/// signature, path and evidence a scan of the same files before the update found.
pub fn set_aside_already_there(update: &mut ScanResult, before: &ScanResult) -> Vec<Finding> {
    let key = |finding: &Finding| (finding.signature_id.clone(), finding.path.clone(), finding.evidence.as_ref().map(|evidence| evidence.code_points()).unwrap_or_default());
    let earlier: Vec<_> = before.findings.iter().map(key).collect();
    let (already, kept): (Vec<Finding>, Vec<Finding>) = update.findings.drain(..).partition(|finding| finding.confidence != Confidence::Confirmed && earlier.contains(&key(finding)));
    update.findings = kept;
    already
}

/// Name the open folder by its last part, as written.
pub fn folder_name(repo: &Path) -> String {
    absolute(repo).file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Write a folder whole, its `.` and `..` parts applied as written.
pub fn absolute(repo: &Path) -> PathBuf {
    let joined = if repo.is_absolute() { repo.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(repo) };
    let mut out = PathBuf::new();
    for part in joined.components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Build the way through for a held update: let the checked commit in after review, or leave the
/// folder unchanged. An infected update also asks for the folder's name.
pub fn decision(repo: &Path, into: &Path, commit: &str, verdict: &str) -> HeldDecision {
    let let_in = ["saw", "govern", "apply", "--repo", &repo.to_string_lossy(), "--into", &into.to_string_lossy(), "--accept", commit].map(String::from).to_vec();
    let infected = verdict == INFECTED;
    HeldDecision {
        choices: vec![LET_IN.into(), LEAVE_UNCHANGED.into()],
        let_in,
        confirm: if infected { "typed" } else { "yes" }.into(),
        type_to_confirm: infected.then(|| folder_name(repo)),
        let_in_later: None,
    }
}

/// Write what the user should do about a held update, given its findings described, the ones the
/// folder already had, the checked commit and whether saw can let it in.
pub fn next_steps(verdict: &str, findings: &[Finding], already_there: &[Finding], commit: &str, can_let_in: bool) -> Vec<String> {
    let mut steps = Vec::new();
    let short: String = commit.chars().take(12).collect();
    if verdict == INFECTED {
        if !short.is_empty() {
            steps.push(format!("Do not merge, check out or run anything from {short}."));
        }
        steps.extend([
            "Tell whoever pushed it: their account or machine may be compromised.".to_string(),
            "If it is already in your own branches, run `saw fix`, then `saw fix amend`.".to_string(),
            "Before you change any password, run `saw audit`.".to_string(),
        ]);
    } else if verdict == SUSPICIOUS {
        for finding in findings {
            steps.push(format!("Check {}: {}. Make sure it is yours.", finding.path.with_surrogates_replaced(), finding.description));
        }
        if can_let_in {
            steps.push(format!("If it is, let {short} in; saw applies exactly the update it checked."));
        }
    }
    for finding in already_there {
        steps.push(format!("The update changes {}; this was already there before it: {}", finding.path.with_surrogates_replaced(), finding.description));
    }
    steps
}

/// Gather what the terminal shows about a held update for the status record: its findings by the
/// recorded fields, the command and the folder it ran in, the next steps and whether let-in reviews it.
pub fn details(findings: &[Value], command: &[String], folder: &Path, next_steps: &[String], let_in: bool) -> Vec<(String, Value)> {
    let text = |words: &[String]| Value::list(words.iter().map(|word| Value::Text(word.clone())).collect());
    let recorded = findings
        .iter()
        .filter(|finding| finding.as_map().is_some())
        .map(|finding| Value::map(RECORDED_FINDING_FIELDS.iter().map(|field| (Value::Text((*field).into()), finding.get(field).unwrap_or(Value::Null))).collect()))
        .collect();
    vec![
        ("findings".into(), Value::list(recorded)),
        ("command".into(), Value::map(vec![(Value::Text("argv".into()), text(command)), (Value::Text("folder".into()), Value::text(os_text(folder.as_os_str())))])),
        ("next_steps".into(), text(next_steps)),
        ("let_in".into(), Value::Bool(let_in)),
    ]
}
