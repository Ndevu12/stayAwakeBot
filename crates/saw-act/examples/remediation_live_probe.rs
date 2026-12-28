//! Answers one JSON request a line: clears a live checkout through a marker scan, or runs a local fix or
//! discard over scripted services, and prints what each did.

use saw_model::fix_report::discarded::DiscardOutcome;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use saw_act::remediation::changes::GitignoreMarkers;
use saw_act::remediation::git_settings::SettingsRemoval;
use saw_act::remediation::live::{CheckoutChoices, CheckoutRead, CheckoutResult, CheckoutScan, LiveCheckout, clean_checkout};
use saw_act::remediation::oracle::{ContentJudge, SCAN_ERROR};
use saw_act::remediation::preserve::Checkout;
use saw_act::remediator::{FixOnWorkers, FixOutcome, FixServices, FixVerdict, FixWorkers, Grade, Progress, discard_local, fix_local, fix_status, fix_tag, fix_tally};
use saw_git::{Folders, Git};
use saw_model::finding::Finding;
use saw_platform::files::path_of_text;
use saw_platform::os_text::os_text;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::{Value as Json, json};

/// The start of the payload sample, written backwards and turned round at run time.
fn payload_mark() -> Vec<u8> {
    "'=]'!'[labolg".chars().rev().collect::<String>().into_bytes()
}

fn text(value: &Json) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn texts(value: &Json) -> Vec<String> {
    value.as_array().into_iter().flatten().map(text).collect()
}

/// Confirms content carrying the payload sample and fails to judge content marked BROKEN.
struct SampleJudge;

impl ContentJudge for SampleJudge {
    fn confirms(&self, content: &[u8], _path: &str, is_symlink: bool) -> Option<String> {
        let holds = |mark: &[u8]| content.windows(mark.len()).any(|window| window == mark);
        if holds(b"BROKEN") {
            return Some(SCAN_ERROR.to_string());
        }
        holds(&payload_mark()).then(|| if is_symlink { "payload-link" } else { "payload" }.to_string())
    }
}

/// Reads every regular file under the repository or one folder of it, in sorted order.
struct MarkerScan<'a> {
    exclude_dirs: &'a BTreeSet<String>,
}

impl MarkerScan<'_> {
    fn walk(&self, repo: &Path, folder: &Path, whole: bool, read: &mut CheckoutRead) {
        let Ok(listing) = std::fs::read_dir(folder) else { return };
        let mut entries: Vec<_> = listing.flatten().map(|entry| entry.path()).collect();
        entries.sort();
        for path in entries {
            let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
            if path.is_symlink() {
                continue;
            }
            if path.is_dir() {
                if name != ".git" && (whole || !self.exclude_dirs.contains(&name)) {
                    self.walk(repo, &path, whole, read);
                }
                continue;
            }
            let Ok(bytes) = std::fs::read(&path) else { continue };
            let holds = |mark: &[u8]| bytes.windows(mark.len()).any(|window| window == mark);
            read.unread |= holds(b"BROKEN");
            let relative = os_text(path.strip_prefix(repo).unwrap_or(&path).as_os_str());
            let mut extra = json!({});
            let (confidence, remediation) = if holds(b"MALICIOUS-DEP") {
                extra = json!({"dependency_state": "malicious", "package_name": "evil-pkg", "package": "evil-pkg@1.0.0"});
                ("confirmed", "manual")
            } else if holds(&payload_mark()) {
                ("confirmed", "remove-file")
            } else if holds(b"HEURISTIC") {
                ("heuristic", "remove-file")
            } else if holds(b"REPORTED") {
                ("confirmed", "report")
            } else {
                continue;
            };
            let shown = relative.with_surrogates_replaced();
            let mut finding = json!({"signature_id": "payload", "category": "worm", "severity": "critical", "path": "",
                "description": format!("payload in {shown}"), "remediation": remediation, "confidence": confidence,
                "related_paths": [], "payload_paths": [], "refs": [], "composed_evidence": false, "advisory_only": false,
                "line": null, "evidence": null, "vector": null, "commit_sha": null, "fix_advice": null, "fixed_version": null,
                "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": []});
            finding.as_object_mut().expect("an object").extend(extra.as_object().expect("an object").clone());
            let mut finding = serde_json::from_value::<Finding>(finding).expect("a finding");
            finding.path = relative;
            read.findings.push(finding);
        }
    }
}

impl CheckoutScan for MarkerScan<'_> {
    fn read(&self, repo: &Path, within: Option<&SurrogateText>) -> CheckoutRead {
        let mut read = CheckoutRead::default();
        let folder = within.map_or_else(|| repo.to_path_buf(), |folder| repo.join(path_of_text(folder).unwrap_or_default()));
        self.walk(repo, &folder, within.is_some(), &mut read);
        read
    }
}

/// Write each path quoted twice in JSON, keeping lone surrogates.
fn quoted(paths: &[SurrogateText]) -> Json {
    Json::Array(paths.iter().map(|path| Json::String(serde_json::to_string(path).expect("written"))).collect())
}

fn result_json(done: &CheckoutResult) -> Json {
    let removed = &done.removed;
    json!({"confirmed": done.confirmed, "left_alone": quoted(&done.left_alone), "removed": quoted(&removed.removed),
        "stripped": quoted(&removed.stripped), "absent": quoted(&removed.absent), "unread": quoted(&removed.unread),
        "refused": quoted(&removed.refused), "kept": {"branch": done.kept.branch,
        "files": done.kept.files, "reason": done.kept.reason, "blocked": done.kept.blocked}, "scan_error": done.scan_error,
        "failure": done.failure, "staged": quoted(&done.staged), "unstaged": quoted(&done.unstaged), "cleared": quoted(&done.cleared), "index_unread": done.index_unread,
        "settings_left": done.settings_left, "copies_removed": done.copies_removed, "copies_left": done.copies_left,
        "report": done.report.as_ref().map(|report| json!({"acted": report.acted(), "trees": report.removed_trees})),
        "infected": done.infected(), "is_unread": done.unread(), "still_in": quoted(&done.still_in()), "complete": done.complete()})
}

fn checkout_answer(case: &Json, markers: &GitignoreMarkers) -> Json {
    let env: BTreeMap<OsString, OsString> =
        case["env"].as_object().into_iter().flatten().map(|(key, value)| (key.into(), text(value).into())).collect();
    let git = Git::new(Folders { empty_hooks: PathBuf::from(text(&case["hooks"])), neutral: PathBuf::from(text(&case["neutral"])) }, env);
    let repo = PathBuf::from(text(&case["repo"]));
    let scratch = Scratch::new(PathBuf::from(text(&case["scratch"])), PathBuf::from(text(&case["scratch"])).join("kept"));
    let exclude_dirs: BTreeSet<String> = texts(&case["exclude_dirs"]).into_iter().collect();
    let given = &case["settings"];
    let settings = SettingsRemoval {
        stripped: texts(&given["stripped"]),
        absent: texts(&given["absent"]),
        unread: texts(&given["unread"]),
        left_reasons: texts(&given["left_reasons"]),
        left_paths: texts(&given["left_paths"]),
        confirmed_hook_left: given["confirmed_hook_left"].as_bool().unwrap_or(false),
    };
    let take_settings = |_: &[Finding]| settings.clone();
    let copies = || (texts(&case["copies"][0]), texts(&case["copies"][1]));
    let chosen: BTreeSet<SurrogateText> = texts(&case["choose"]).into_iter().map(SurrogateText::from).collect();
    let choose = |_: &[Finding]| chosen.clone();
    let keep: Vec<SurrogateText> = texts(&case["keep"]).into_iter().map(SurrogateText::from).collect();
    let scan = MarkerScan { exclude_dirs: &exclude_dirs };
    let stamp = text(&case["stamp"]);
    let live = LiveCheckout {
        checkout: Checkout { git: &git, repo: &repo, scratch: &scratch },
        scan: &scan,
        judge: &SampleJudge,
        markers,
        exclude_dirs: &exclude_dirs,
        max_file_bytes: case["max_file_bytes"].as_u64().unwrap_or(2_000_000),
        take_settings: &take_settings,
        restore_own_files: &|_| Vec::new(),
        remove_kept_copies: &copies,
        stamp: &stamp,
    };
    let choices = CheckoutChoices {
        keep: &keep,
        lockfile_roots: &[],
        base_confirmed: case["base_confirmed"].as_bool().unwrap_or(false),
        remove_lockfiles: case["remove_lockfiles"].as_bool().unwrap_or(true),
        choose_dependencies: if case["choose"].is_null() { None } else { Some(&choose) },
    };
    let answer = result_json(&clean_checkout(&live, &choices));
    scratch.release();
    answer
}

/// A verdict the script names: its grade, whether it acted, and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Scripted(Grade, bool, String);

impl FixVerdict for Scripted {
    fn grade(&self) -> Grade {
        self.0
    }
    fn acted(&self) -> bool {
        self.1
    }
    fn render(&self, attended: bool) -> String {
        if attended { format!("{} (attended)", self.2) } else { self.2.clone() }
    }
}

struct ScriptedServices<'a>(&'a Json);

impl ScriptedServices<'_> {
    fn answer(&self, kind: &str, key: &str) -> Result<Option<Scripted>, String> {
        match &self.0[kind][key] {
            Json::Null => Ok(None),
            Json::String(error) => Err(error.clone()),
            verdict => {
                let grade = match verdict["grade"].as_str() {
                    Some("done") => Grade::Done,
                    Some("history-remains") => Grade::HistoryRemains,
                    _ => Grade::NeedsReview,
                };
                Ok(Some(Scripted(grade, verdict["acted"].as_bool().unwrap_or(false), text(&verdict["text"]))))
            }
        }
    }
    fn said(&self, kind: &str, repo: &Path) -> Result<String, String> {
        let said = text(&self.0[kind][&*repo.to_string_lossy()]);
        said.strip_prefix("raise:").map_or(Ok(said.clone()), |error| Err(error.to_string()))
    }
}

impl<'j> FixOnWorkers for ScriptedServices<'j> {
    type Workers<'w> = &'w ScriptedServices<'j> where Self: 'w;
    fn workers(&self) -> &ScriptedServices<'j> {
        self
    }
}

impl FixServices for ScriptedServices<'_> {
    type Verdict = Scripted;
    fn home(&self) -> PathBuf {
        PathBuf::from(text(&self.0["home"]))
    }
    fn bare_run_targets(&self) -> Vec<SurrogateText> {
        texts(&self.0["bare"]).iter().map(SurrogateText::from).collect()
    }
    fn enclosing_repo_root(&self) -> PathBuf {
        PathBuf::from(text(&self.0["enclosing"]))
    }
    fn local_repos(&self, patterns: &[SurrogateText], _sweep: bool) -> Vec<PathBuf> {
        patterns.iter().flat_map(|pattern| texts(&self.0["repos"][pattern.as_str().unwrap_or_default()])).map(PathBuf::from).collect()
    }
    fn no_repository_in(&self, patterns: &[SurrogateText]) -> String {
        format!("no repository in {}", patterns.iter().map(SurrogateText::with_surrogates_replaced).collect::<Vec<_>>().join(", "))
    }
    fn resolve_token(&self) -> (Option<String>, Option<String>) {
        (self.0["token"].as_str().map(str::to_string), self.0["source"].as_str().map(str::to_string))
    }
    fn preflight(&self, _token: Option<&str>) -> Option<String> {
        self.0["preflight"].as_str().map(str::to_string)
    }
    fn act_token(&self, token: Option<&str>, _source: Option<&str>, repo: &Path) -> (Option<String>, Option<String>) {
        match self.0["act_refusal"][&*repo.to_string_lossy()].as_str() {
            Some(refusal) => (None, Some(refusal.to_string())),
            None => (token.map(str::to_string), None),
        }
    }
    fn ref_exists(&self, _repo: &Path, name: &str) -> bool {
        texts(&self.0["refs"]).iter().any(|known| known == name)
    }
    fn attended(&self) -> bool {
        self.0["attended"].as_bool().unwrap_or(false)
    }
    fn prepare_fix(&self, repo: &Path, base: Option<&str>, spin: bool, ask: bool) -> Result<Option<Scripted>, String> {
        let _ = (spin, ask);
        self.answer("prepared", &format!("{}@{}", repo.to_string_lossy(), base.unwrap_or("")))
    }
    fn submit_fix_pr(&self, repo: &Path, token: Option<&str>, base: Option<&str>, _spin: bool, _ask: bool) -> Result<Option<Scripted>, String> {
        self.answer("submitted", &format!("{}@{}@{}", repo.to_string_lossy(), base.unwrap_or(""), token.unwrap_or("")))
    }
    fn discard_branch(&self, repo: &Path) -> Result<DiscardOutcome, String> {
        self.said("branch_discards", repo).map(DiscardOutcome::done)
    }
    fn discard_pr(&self, repo: &Path, token: Option<&str>) -> Result<DiscardOutcome, String> {
        self.said("pr_discards", repo).map(|said| DiscardOutcome::done(format!("{said} with {}", token.unwrap_or("none"))))
    }
}

impl FixWorkers for &ScriptedServices<'_> {
    type Verdict = Scripted;
    type Worker = ();
    fn worker(&self) -> Result<(), String> {
        Ok(())
    }
    fn act_token(&self, token: Option<&str>, source: Option<&str>, repo: &Path) -> (Option<String>, Option<String>) {
        FixServices::act_token(*self, token, source, repo)
    }
    fn prepare_fix(&self, _worker: &mut (), repo: &Path, base: Option<&str>) -> Result<Option<Scripted>, String> {
        FixServices::prepare_fix(*self, repo, base, false, false)
    }
    fn submit_fix_pr(&self, _worker: &mut (), repo: &Path, token: Option<&str>, base: Option<&str>) -> Result<Option<Scripted>, String> {
        FixServices::submit_fix_pr(*self, repo, token, base, false, false)
    }
}

/// Keeps every line and target the run reports.
struct Recorded(Mutex<Vec<String>>);

impl Progress for Recorded {
    fn enabled(&self) -> bool {
        false
    }
    fn line(&self, text: &str) {
        self.0.lock().expect("lines").push(text.to_string());
    }
    fn target(&self, label: &str, index: usize, of: usize) {
        self.line(&format!("target {label} {index}/{of}"));
    }
    fn start(&self, steps: usize) {
        self.line(&format!("start {steps}"));
    }
}

fn outcomes_json(outcomes: &[FixOutcome<Scripted>]) -> Json {
    let rows: Vec<Json> =
        outcomes.iter().map(|outcome| json!([outcome.summary, outcome.needs_review(), outcome.acted, outcome.repository, fix_tag(outcome)])).collect();
    json!({"outcomes": rows, "tally": fix_tally(outcomes), "status": format!("{:?}", fix_status(outcomes))})
}

fn remediator_answer(case: &Json) -> Json {
    let services = ScriptedServices(&case["services"]);
    let progress = Recorded(Mutex::new(Vec::new()));
    let paths: Vec<SurrogateText> = texts(&case["paths"]).iter().map(SurrogateText::from).collect();
    let mut answer = if case["op"] == "fix_local" {
        let workers = case["workers"].as_u64().unwrap_or(1) as usize;
        let done = fix_local(&services, &progress, &paths, case["publish"].as_bool().unwrap_or(false), &texts(&case["branches"]), workers,
            case["resolver"].as_bool().unwrap_or(false));
        outcomes_json(&done.unwrap_or_default())
    } else {
        {
            let done = discard_local(&services, &progress, &paths, case["branch"].as_bool().unwrap_or(false), case["pr"].as_bool().unwrap_or(false));
            json!({"outcomes": done.outcomes.into_iter().map(|outcome| outcome.line).collect::<Vec<_>>()})
        }
    };
    answer["lines"] = json!(progress.0.into_inner().expect("lines"));
    answer
}

fn main() {
    let signatures: Vec<_> = saw_engine::policy::packaged_signatures().unwrap().every_signature().into_iter().cloned().collect();
    let markers = GitignoreMarkers::new(&signatures).unwrap();
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let case: Json = serde_json::from_str(&line.expect("a line")).expect("a request");
        let answer = if case["op"] == "checkout" { checkout_answer(&case, &markers) } else { remediator_answer(&case) };
        writeln!(out, "{answer}").expect("written");
    }
}
