//! Print what the amend repair plan answers for each JSON request on standard input, judging a
//! version by the request's `mark` and leaving the paths in `unjudged` unjudged.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use saw_act::amend::history::{LinkedFiles, PathCheck, Placing, carries_in};
use saw_act::amend::plan::{
    PlanRepo, Purges, Removals, Scheduled, Stop, Substitutes, add_version_carriers, branches_left, carrying_commits, checkout_in_the_way, clean_ancestor,
    commits_after, confirmed_deliveries, content_targets, delivered_removals, foreign_history, foreign_targets, former_paths, holding_a_confirmed_version,
    only_the_confirmed, path_at, path_items, predates_content_targets, purge_carriers, refs_still_reaching, register_blob_removal, register_merge_file_removal,
    register_operator_removal, register_purge, register_removal, register_substitute, register_supply, uncertain_items, unhandled_confirmed, unhandled_items, where_held,
};
use saw_act::remediation::changes::GitignoreMarkers;
use saw_act::remediation::delivery::{Ordered, Origin};
use saw_act::remediation::oracle::ContentJudge;
use saw_detect::signatures::Signature;
use saw_engine::policy::packaged_signatures;
use saw_git::history::GitRepo;
use saw_git::history::reads::{Entry, ObjectReads};
use saw_git::merge::Unread;
use saw_git::own_view::OwnView;
use saw_git::write::replacement::Replacement;
use saw_git::{Folders, Git};
use saw_model::finding::Finding;
use saw_model::fix_report::questions::UncertainItem;
use saw_platform::env::Environment;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::{Value, json};

struct MarkJudge(Vec<String>);

impl ContentJudge for MarkJudge {
    fn confirms(&self, content: &[u8], _path: &str, _is_symlink: bool) -> Option<String> {
        let content = String::from_utf8_lossy(content);
        self.0.iter().any(|trigger| content.contains(trigger.as_str())).then(|| "payload".to_string())
    }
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
    let repo_path = PathBuf::from(text(request, "repo"));
    let objects = GitRepo::new(&repo_path, git, None);
    let view = OwnView::new(git, None, &repo_path);
    let mut repo = PlanRepo::new(git, &repo_path, &objects, &view);
    if let Some(most) = request["most_path_commits"].as_u64() {
        repo.most_path_commits = most as usize;
    }
    if request["ref_walk_spent"].as_bool() == Some(true) {
        repo.ref_walk_deadline = || std::time::Instant::now() - std::time::Duration::from_secs(1);
    }
    let repo = repo;
    let mark = text(request, "mark");
    let mut triggers = strings(&request["triggers"]);
    triggers.push(mark.clone());
    let unjudged = set(&request["unjudged"]);
    let carries = |content: &str| content.contains(&mark);
    let survives = |commit: &str, path: &SurrogateText| -> Option<String> {
        if unjudged.contains(&path.with_surrogates_replaced()) {
            return Some("read-error".into());
        }
        let content = objects.entry_at(commit, path).flatten().and_then(|entry| objects.blob_text(&entry.oid));
        content.is_some_and(|content| carries(&content)).then(|| "carries".into())
    };
    let signatures: Vec<Signature> = packaged_signatures().expect("the packaged signatures").every_signature().into_iter().cloned().collect();
    let (markers, judge) = (GitignoreMarkers::new(&signatures).expect("the markers"), MarkJudge(triggers));
    let placing = Placing { signatures: &signatures, gitignore_markers: &markers, judge: &judge };
    let findings = findings(&request["findings"]);
    let path = SurrogateText::from(text(request, "path"));
    let treeish = text(request, "treeish");
    let mut unread = Vec::new();
    let answer = match text(request, "op").as_str() {
        "content_targets" => {
            let found = content_targets(&objects, &findings, &LinkedFiles::default(), &placing, &mut unread);
            json!(found.iter().map(|target| json!([target.finding.path.with_surrogates_replaced(), target.cleaned])).collect::<Vec<_>>())
        }
        "predates_content_targets" => {
            let found = predates_content_targets(&objects, &findings, &placing, &paths(&request["already"]).into_iter().collect(), &mut unread);
            json!(found.iter().map(|(path, _)| path.with_surrogates_replaced()).collect::<Vec<_>>())
        }
        "foreign_targets" => json!(shown(&foreign_targets(&findings, &LinkedFiles::default(), &MarkJudge(Vec::new())))),
        "unhandled_confirmed" => {
            let cleaned: BTreeMap<SurrogateText, String> = request["cleaned_head"].as_object().into_iter().flatten().map(|(path, text)| (SurrogateText::from(path.as_str()), text.as_str().unwrap_or_default().to_string())).collect();
            json!(shown(&unhandled_confirmed(&findings, &LinkedFiles::default(), &placing, &paths(&request["revert"]).into_iter().collect(), &cleaned, &paths(&request["remove"]).into_iter().collect())))
        }
        "delivered_removals" => {
            let replacements: BTreeMap<String, Replacement> = request["replacements"].as_object().into_iter().flatten().map(|(sha, removed)| (sha.clone(), Replacement { removed: paths(removed), ..Replacement::default() })).collect();
            let purge = holders(&request["purge_holders"]);
            let given = request["purge_holders"].is_object().then_some(&purge);
            json!(shown(&delivered_removals(&replacements, &set(&request["reach"]), &holders(&request["remove_holders"]), given).into_iter().collect::<Vec<_>>()))
        }
        "register_removal" => {
            let mut removals = Removals::default();
            let outcome = register_removal(&repo, &path, &mut removals, &treeish);
            json!({"outcome": scheduled(outcome), "removals": removals_shown(&removals)})
        }
        "register_blob_removal" => {
            let mut removals = Removals::default();
            let outcome = register_blob_removal(&repo, &path, &text(request, "oid"), &mut removals, &strings(&request["delivered_in"]));
            json!({"outcome": scheduled(outcome), "removals": removals_shown(&removals)})
        }
        "commits_after" => json!(commits_after(&objects, &graph(&request["plan"]), &strings(&request["forms"]))),
        "former_paths" => json!(given(former_paths(&objects, &path, &strings(&request["holders"])).map(|found| found.map(|pairs| pairs.into_iter().map(|(path, oid)| json!([path.with_surrogates_replaced(), oid])).collect::<Vec<_>>())))),
        "where_held" => {
            let original_of: BTreeMap<String, String> = request["original_of"].as_object().into_iter().flatten().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect();
            json!(where_held(&objects, &strings(&request["tips"]), &strings(&request["oids"]), &original_of))
        }
        "only_the_confirmed" => {
            let check = only_the_confirmed(&objects, &path, std::rc::Rc::new(carries), &versions(&request["confirmed"]));
            json!(check.map(|check| strings(&request["texts"]).iter().map(|text| check(text)).collect::<Vec<_>>()))
        }
        "holding_a_confirmed_version" => json!(given(holding_a_confirmed_version(&objects, &path, &strings(&request["commits"]), &versions(&request["confirmed"])))),
        "checkout_in_the_way" => {
            let scratch = Scratch::new(PathBuf::from(text(request, "scratch")), PathBuf::from(text(request, "scratch")).join("kept"));
            let found = checkout_in_the_way(&repo, &scratch, &text(request, "name"));
            json!(found.iter().map(|(name, reason)| (name.clone(), json!([reason.cause.name(), reason.detail]))).collect::<BTreeMap<_, _>>())
        }
        "purge_carriers" => json!(given(purge_carriers(&repo, &path, &survives))),
        "register_purge" => {
            let (mut purges, mut held) = (Purges::default(), BTreeMap::new());
            let outcome = register_purge(&repo, &path, &mut purges, &survives, Some(&mut held)).map_err(Stop::from);
            json!({"outcome": scheduled(outcome), "purges": purges_shown(&purges), "holders": holders_shown(&held)})
        }
        "register_merge_file_removal" => {
            let (mut purges, mut taken) = (Purges::default(), Removals::default());
            let outcome = register_merge_file_removal(&repo, &text(request, "merge"), &path, &survives, &mut purges, &mut taken);
            let (outcome, own) = match outcome {
                Ok((outcome, own)) => (scheduled(Ok(outcome)), own),
                Err(stop) => (scheduled(Err(stop)), false),
            };
            json!({"outcome": outcome, "own": own, "purges": purges_shown(&purges), "taken": removals_shown(&taken)})
        }
        "register_operator_removal" => {
            let (mut removals, mut purges, mut held) = (Removals::default(), Purges::default(), BTreeMap::new());
            let outcome = register_operator_removal(&repo, &path, &mut removals, &mut purges, &survives, &treeish, Some(&mut held));
            json!({"outcome": scheduled(outcome), "removals": removals_shown(&removals), "purges": purges_shown(&purges), "holders": holders_shown(&held)})
        }
        "clean_ancestor" => json!(given(clean_ancestor(&repo, &path, &survives).map(|found| found.map(|found| json!([[found.entry.mode, found.entry.oid], found.short, found.commit]))))),
        "register_substitute" => {
            let (mut substitutes, mut held) = (Substitutes::default(), BTreeMap::new());
            let entry = Entry { mode: "100644".into(), oid: text(request, "oid") };
            let outcome = register_substitute(&repo, &path, entry, &mut substitutes, &treeish, Some(&mut held)).map_err(Stop::from);
            json!({"outcome": scheduled(outcome), "substitutes": substitutes_shown(&substitutes), "holders": holders_shown(&held)})
        }
        "register_supply" => {
            let (mut substitutes, mut held) = (Substitutes::default(), BTreeMap::new());
            let outcome = register_supply(&repo, &path, text(request, "content").as_bytes(), &mut substitutes, &judge, Some(&mut held)).map_err(Stop::from);
            json!({"outcome": scheduled(outcome), "substitutes": substitutes_shown(&substitutes), "holders": holders_shown(&held)})
        }
        "unhandled_items" => {
            let survives: Option<&dyn Fn(&str, &SurrogateText) -> Option<String>> = request["survives"].as_bool().unwrap_or(false).then_some(&survives);
            items(&unhandled_items(&repo, &findings, &LinkedFiles::default(), &paths(&request["unhandled"]).into_iter().collect(), survives, &mut unread))
        }
        "path_items" => items(&path_items(&objects, &paths(&request["paths"]), &treeish, &text(request, "introduced_by"), &mut unread, &text(request, "commit"))),
        "uncertain_items" => {
            let origin = Origin { commit: text(request, "origin_commit"), payloads: paths(&request["origin_payloads"]), unread: request["origin_unread"].as_bool().unwrap_or(false) };
            items(&uncertain_items(&objects, &findings, &paths(&request["taken"]).into_iter().collect(), &|_path| origin.clone(), &mut unread))
        }
        "carrying_commits" => json!(given(carrying_commits(&repo, &path, &carries))),
        "confirmed_deliveries" => {
            let infected: Ordered<SurrogateText> = graph(&request["infected"]).into_iter().map(|(sha, listed)| (sha, listed.iter().map(SurrogateText::from).collect())).collect();
            holders_shown(&confirmed_deliveries(&objects, &infected, &survives, &mut unread))
        }
        "add_version_carriers" => {
            let mut deliveries: Ordered<SurrogateText> = Vec::new();
            add_version_carriers(&repo, &holders(&request["proven"]), &mut deliveries, &mut unread);
            json!(deliveries.iter().map(|(sha, listed)| json!([sha, shown(listed)])).collect::<Vec<_>>())
        }
        "foreign_history" => json!(given(foreign_history(&repo, &path, &text(request, "oid")))),
        "path_at" => json!(path_at(&objects, &treeish, &path)),
        "branches_left" => {
            let check = |reference: &str, path: &SurrogateText| carries_in(&objects, reference, path, &carries);
            let checks: Vec<(SurrogateText, PathCheck<'_>)> = paths(&request["checked"]).into_iter().map(|path| (path, &check as PathCheck<'_>)).collect();
            let (left, unsure) = branches_left(&repo, &checks, &set(&request["covered"]));
            json!({"left": left, "unsure": unsure})
        }
        "refs_still_reaching" => {
            let (holding, unsure) = refs_still_reaching(&repo, &set(&request["oids"]), &strings(&request["clean_tips"]));
            json!({"holding": holding, "unsure": unsure})
        }
        other => json!({"error": format!("no such op {other}")}),
    };
    json!({"answer": answer, "unread": unread})
}

fn scheduled(outcome: Result<Scheduled, Stop>) -> Value {
    match outcome {
        Ok(done) => json!(done.name()),
        Err(Stop::Unread(Unread(subject))) => json!({"unread": subject}),
        Err(Stop::DeliveryGone(path)) => json!({"gone": path.with_surrogates_replaced()}),
    }
}

fn given<T: serde::Serialize>(found: Result<T, Unread>) -> Value {
    match found {
        Ok(value) => json!(value),
        Err(Unread(subject)) => json!({"unread": subject}),
    }
}

fn removals_shown(removals: &Removals) -> Value {
    json!({"blobs": removals.blobs.iter().map(|(path, oid)| (path.with_surrogates_replaced(), oid.clone())).collect::<BTreeMap<_, _>>(), "commits": removals.commits, "holders": holders_shown(&removals.holders)})
}

fn purges_shown(purges: &Purges) -> Value {
    json!({"paths": shown(&purges.paths.iter().cloned().collect::<Vec<_>>()), "commits": purges.commits})
}

fn substitutes_shown(substitutes: &Substitutes) -> Value {
    json!({"by_path": substitutes.by_path.iter().map(|(path, (old, entry))| (path.with_surrogates_replaced(), json!([old, [entry.mode, entry.oid]]))).collect::<BTreeMap<_, _>>(), "commits": substitutes.commits})
}

fn holders_shown(held: &BTreeMap<SurrogateText, BTreeSet<String>>) -> Value {
    json!(held.iter().map(|(path, shas)| (path.with_surrogates_replaced(), shas.clone())).collect::<BTreeMap<_, _>>())
}

fn items(found: &[UncertainItem]) -> Value {
    json!(found.iter().map(|item| json!({
        "path": item.path, "category": item.category, "signature_id": item.signature_id, "description": item.description,
        "preview": item.preview.iter().map(|byte| format!("{byte:02x}")).collect::<String>(), "introduced_by": item.introduced_by,
        "arrived_with_removed": item.arrived_with_removed, "confirmed": item.confirmed, "restore_candidate": item.restore_candidate,
        "restore_source": item.restore_source, "keep_content": item.keep_content, "origin_unread": item.origin_unread, "commit": item.commit,
        "restore_commit": item.restore_commit,
    })).collect::<Vec<_>>())
}

fn findings(value: &Value) -> Vec<Finding> {
    value.as_array().into_iter().flatten().map(|given| {
        serde_json::from_value(json!({"signature_id": given["signature_id"].as_str().unwrap_or("payload"), "category": given["category"], "severity": "critical",
            "path": given["path"], "description": "payload", "remediation": given["remediation"], "confidence": given["confidence"],
            "related_paths": given["related_paths"].as_array().cloned().unwrap_or_default(), "payload_paths": [], "refs": [], "composed_evidence": false,
            "advisory_only": given["advisory_only"].as_bool().unwrap_or(false), "line": null, "evidence": null, "vector": null, "commit_sha": given["commit_sha"],
            "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": []}))
        .expect("a finding")
    }).collect()
}

fn shown(listed: &[SurrogateText]) -> Vec<String> {
    listed.iter().map(SurrogateText::with_surrogates_replaced).collect()
}

fn text(request: &Value, key: &str) -> String {
    request[key].as_str().unwrap_or_default().to_string()
}

fn strings(value: &Value) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
}

fn paths(value: &Value) -> Vec<SurrogateText> {
    strings(value).iter().map(SurrogateText::from).collect()
}

fn set(value: &Value) -> BTreeSet<String> {
    strings(value).into_iter().collect()
}

fn holders(value: &Value) -> BTreeMap<SurrogateText, BTreeSet<String>> {
    value.as_object().into_iter().flatten().map(|(path, shas)| (SurrogateText::from(path.as_str()), set(shas))).collect()
}

fn versions(value: &Value) -> BTreeSet<(SurrogateText, String)> {
    value.as_array().into_iter().flatten().map(|pair| (SurrogateText::from(pair[0].as_str().unwrap_or_default()), pair[1].as_str().unwrap_or_default().to_string())).collect()
}

fn graph(value: &Value) -> Vec<(String, Vec<String>)> {
    value.as_array().into_iter().flatten().map(|pair| (pair[0].as_str().unwrap_or_default().to_string(), strings(&pair[1]))).collect()
}
