//! Print what the amend history findings answer for each JSON request on standard input.
//! A version carrying the request's `mark` is confirmed, one carrying `partly` is read in part.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use saw_act::amend::history::{
    HistoryPayloads, PathCheck, Placing, Reading, carries_in, VersionScan, VersionsScanned, arrived_versions, branches_carrying_any, committed_anywhere, merge_payload, note_decided,
    partly_read_reasons, payload_blobs, payload_left, read_past_commits, reached_from, rewrite_boundary, same_checkout,
};
use saw_act::remediation::changes::GitignoreMarkers;
use saw_act::remediation::oracle::ContentJudge;
use saw_detect::signatures::Signature;
use saw_engine::policy::packaged_signatures;
use saw_git::history::{GitHistory, GitRepo};
use saw_git::history::reads::ObjectReads;
use saw_git::pushed::Introduced;
use saw_git::{Folders, Git};
use saw_model::finding::Finding;
use saw_platform::env::Environment;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::{Value, json};

struct MarkScan<'a> {
    objects: &'a GitRepo<'a>,
    triggers: Vec<String>,
    categories: BTreeMap<String, String>,
    partly: String,
}

impl VersionScan for MarkScan<'_> {
    fn scan(&self, _repo: &Path, _display: &str, versions: &[Introduced]) -> VersionsScanned {
        let mut scanned = VersionsScanned::default();
        for (at, version) in versions.iter().enumerate() {
            let path = version.path.with_surrogates_replaced();
            let Some(bytes) = self.objects.blob_bytes(&version.oid) else {
                scanned.unread.insert(path);
                continue;
            };
            let content = String::from_utf8_lossy(&bytes);
            if self.triggers.iter().any(|trigger| content.contains(trigger.as_str())) {
                let category = self.categories.get(&path).map_or("worm", String::as_str);
                let remediation = if path.ends_with(".js") || category != "worm" { "manual" } else { "remove-file" };
                scanned.findings.push((finding(&path, category, remediation), Some(at)));
            } else if content.contains(&self.partly) {
                scanned.in_part.insert(path.clone());
                if path.ends_with(".sh") {
                    scanned.runnable.insert(path);
                }
            }
        }
        scanned
    }
}

struct MarkJudge(Vec<String>);

impl ContentJudge for MarkJudge {
    fn confirms(&self, content: &[u8], _path: &str, _is_symlink: bool) -> Option<String> {
        let content = String::from_utf8_lossy(content);
        self.0.iter().any(|trigger| content.contains(trigger.as_str())).then(|| "payload".to_string())
    }
}

fn finding(path: &str, category: &str, remediation: &str) -> Finding {
    serde_json::from_value(json!({"signature_id": "payload", "category": category, "severity": "critical", "path": path,
        "description": "payload", "remediation": remediation, "confidence": "confirmed", "related_paths": [], "payload_paths": [],
        "refs": [], "composed_evidence": false, "advisory_only": false, "line": null, "evidence": null, "vector": null,
        "commit_sha": null, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null,
        "package_name": null, "reference": null, "also_reads": []}))
    .expect("a finding")
}

fn main() -> Result<(), String> {
    let inherited = Environment::from_process().os_variables().clone();
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let folders = Folders { empty_hooks: text(&request, "empty_hooks").into(), neutral: text(&request, "neutral").into() };
        for folder in [&folders.empty_hooks, &folders.neutral] {
            std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
        }
        let git = Git::new(folders, inherited.clone());
        writeln!(out, "{}", answered(&git, &request)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn answered(git: &Git, request: &Value) -> Value {
    let repo = PathBuf::from(text(request, "repo"));
    let objects = GitRepo::new(&repo, git, None);
    let mark = text(request, "mark");
    let mut triggers = strings(&request["triggers"]);
    triggers.push(mark.clone());
    let categories: BTreeMap<String, String> = request["categories"].as_object().into_iter().flatten().map(|(path, category)| (path.clone(), category.as_str().unwrap_or_default().to_string())).collect();
    let scan = MarkScan { objects: &objects, triggers: triggers.clone(), categories, partly: text(request, "partly") };
    let scratch_dir = PathBuf::from(text(request, "neutral")).join("scratch");
    let scratch = Scratch::new(scratch_dir.clone(), scratch_dir.join("kept"));
    let merges = GitHistory::new(&repo, git, None, &scratch);
    let reading = Reading { git, repo: &repo, objects: &objects, merges: &merges, display: "repo", scan: &scan };
    let carries = |content: &str| content.contains(&mark);
    let survives = |commit: &str, path: &SurrogateText| objects.entry_at(commit, path).flatten().and_then(|entry| objects.blob_text(&entry.oid)).is_some_and(|content| carries(&content));
    match text(request, "op").as_str() {
        "read_past_commits" => {
            let signatures: Vec<Signature> = if request["real"].as_bool() == Some(true) {
                packaged_signatures().expect("the packaged signatures").every_signature().into_iter().cloned().collect()
            } else {
                Vec::new()
            };
            let (markers, judge) = (GitignoreMarkers::new(&signatures).expect("the markers"), MarkJudge(triggers.clone()));
            let placing = Placing { signatures: &signatures, gitignore_markers: &markers, judge: &judge };
            let skipped = versions(&request["skip"]);
            let skip = |path: &SurrogateText, oid: &str| skipped.contains(&(path.with_surrogates_replaced(), oid.to_string()));
            let owned: BTreeSet<SurrogateText> = strings(&request["owned"]).iter().map(SurrogateText::from).collect();
            let mut out = HistoryPayloads::default();
            read_past_commits(&reading, &placing, &skip, &owned, &mut out);
            payloads(&out)
        }
        "payload_left" => {
            let rewritten: Vec<(String, String)> = pairs(&request["rewritten"]);
            let check = |sha: &str, path: &SurrogateText| carries_in(&objects, sha, path, &carries);
            let checks: BTreeMap<SurrogateText, PathCheck<'_>> = strings(&request["checked"]).iter().map(|path| (SurrogateText::from(path), &check as PathCheck<'_>)).collect();
            let (left, unsure) = payload_left(&objects, &set(&request["olds"]), &set(&request["rebuilt"]), &rewritten, &checks, &paths_to(&request["remove"]));
            json!({"left": left, "unsure": unsure})
        }
        "merge_payload" => {
            let (oids, unread) = merge_payload(&objects, &by_merge(&request["swept"]), &by_merge(&request["anchored"]), &survives);
            json!({"oids": oids, "unread": unread})
        }
        "arrived_versions" => {
            let (oids, unread) = arrived_versions(&objects, &by_merge(&request["swept"]), &set(&request["payload"]));
            json!({"oids": oids, "unread": unread})
        }
        "payload_blobs" => {
            let holders: BTreeMap<SurrogateText, Vec<String>> = by_merge(&request["purge_holders"]).into_iter().map(|(path, shas)| (SurrogateText::from(path), shas.iter().map(|sha| sha.with_surrogates_replaced()).collect())).collect();
            let clean: BTreeMap<SurrogateText, &dyn Fn(&str) -> bool> = strings(&request["clean"]).iter().map(|path| (SurrogateText::from(path), &carries as &dyn Fn(&str) -> bool)).collect();
            let (oids, unsure) = payload_blobs(&objects, &paths_to(&request["remove"]), &strings(&request["substituted"]), &holders, &clean, &strings(&request["clean_commits"]), Default::default());
            json!({"oids": oids, "unread": unsure})
        }
        "rewrite_boundary" => json!(rewrite_boundary(&graph(&request["plan"]))),
        "reached_from" => json!(reached_from(&graph(&request["graph"]), &strings(&request["tips"]))),
        "branches_carrying_any" => json!(branches_carrying_any(&reading, &strings(&request["infected"]))),
        "committed_anywhere" => json!(committed_anywhere(&objects, &SurrogateText::from(text(request, "path")))),
        "same_checkout" => json!(same_checkout(Path::new(&text(request, "holder")), &repo)),
        "note_decided" => {
            let (mut decided, mut undecided, mut unread) = (BTreeSet::new(), BTreeSet::new(), Vec::new());
            for path in strings(&request["paths"]) {
                note_decided(&objects, &text(request, "treeish"), &SurrogateText::from(path), &mut decided, &mut undecided, &mut unread);
            }
            json!({"decided": listed(&decided), "undecided": undecided.iter().map(SurrogateText::with_surrogates_replaced).collect::<Vec<_>>(), "unread": unread})
        }
        "partly_read_reasons" => {
            let reasons = partly_read_reasons(&set(&request["partly"]), &set(&request["runnable"]), &set(&request["found_at"]), request["submodules"].as_u64().unwrap_or(0) as usize);
            json!(reasons.iter().map(|reason| json!([reason.cause.name(), reason.detail, reason.subjects])).collect::<Vec<_>>())
        }
        other => json!({"error": format!("no such op {other}")}),
    }
}

fn payloads(out: &HistoryPayloads<'_>) -> Value {
    let mut manual = out.manual.clone();
    manual.sort();
    let mut unread = out.unread.clone();
    unread.sort();
    json!({
        "take_out": out.take_out.iter().map(|((path, oid), commits)| (format!("{} {oid}", path.with_surrogates_replaced()), commits)).collect::<BTreeMap<_, _>>(),
        "excise": out.excise.keys().map(SurrogateText::with_surrogates_replaced).collect::<Vec<_>>(),
        "repaired": listed(&out.repaired), "manual": manual, "named": listed(&out.named), "judged": listed(&out.judged),
        "confirmed": listed(&out.confirmed), "region": out.region, "unread": unread, "partly_read": out.partly_read,
        "runnable": out.runnable, "submodules": out.submodules, "on_other_refs": out.on_other_refs, "cut_at": out.cut_at,
    })
}

fn listed(versions: &BTreeSet<(SurrogateText, String)>) -> Vec<String> {
    let mut shown: Vec<String> = versions.iter().map(|(path, oid)| format!("{} {oid}", path.with_surrogates_replaced())).collect();
    shown.sort();
    shown
}

fn text(request: &Value, key: &str) -> String {
    request[key].as_str().unwrap_or_default().to_string()
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
}

fn set(value: &Value) -> BTreeSet<String> {
    strings(value).into_iter().collect()
}

fn pairs(value: &Value) -> Vec<(String, String)> {
    value.as_array().into_iter().flatten().map(|pair| (pair[0].as_str().unwrap_or_default().to_string(), pair[1].as_str().unwrap_or_default().to_string())).collect()
}

fn versions(value: &Value) -> BTreeSet<(String, String)> {
    pairs(value).into_iter().collect()
}

fn paths_to(value: &Value) -> BTreeMap<SurrogateText, String> {
    value.as_object().into_iter().flatten().map(|(path, oid)| (SurrogateText::from(path.as_str()), oid.as_str().unwrap_or_default().to_string())).collect()
}

fn by_merge(value: &Value) -> BTreeMap<String, Vec<SurrogateText>> {
    value.as_object().into_iter().flatten().map(|(merge, paths)| (merge.clone(), strings(paths).iter().map(SurrogateText::from).collect())).collect()
}

fn graph(value: &Value) -> Vec<(String, Vec<String>)> {
    value.as_array().into_iter().flatten().map(|pair| (pair[0].as_str().unwrap_or_default().to_string(), strings(&pair[1]))).collect()
}
