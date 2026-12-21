//! Answers one JSON request a line about a repository: what a delivery brought, which merges are swept, and what is saved on the uncommitted-work branch.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use saw_act::remediation::delivery::{self as delivery, Brought, Ordered, Unread};
use saw_act::remediation::preserve::{self as preserve, Checkout, Named};
use saw_git::history::GitRepo;
use saw_git::history::deliveries::Walk;
use saw_git::{Folders, Git};
use saw_model::finding::Finding;
use saw_platform::sandbox::scratch::Scratch;
use saw_utils::encodings::surrogate_text::SurrogateText;
use serde_json::{Value as Json, json};

fn text(value: &Json) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn texts(value: &Json) -> Vec<String> {
    value.as_array().into_iter().flatten().map(text).collect()
}

fn paths(value: &Json) -> Vec<SurrogateText> {
    texts(value).into_iter().map(SurrogateText::from).collect()
}

fn bytes(value: &Json) -> Vec<Vec<u8>> {
    texts(value).into_iter().map(String::into_bytes).collect()
}

fn shown(path: &SurrogateText) -> Json {
    json!(path.with_surrogates_replaced())
}

fn shown_all(found: &[SurrogateText]) -> Json {
    Json::Array(found.iter().map(shown).collect())
}

fn ordered(map: &Ordered<SurrogateText>) -> Json {
    Json::Array(
        map.iter()
            .map(|(key, values)| json!([key, shown_all(values)]))
            .collect(),
    )
}

fn ordered_from(value: &Json) -> Ordered<SurrogateText> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .map(|pair| (text(&pair[0]), paths(&pair[1])))
        .collect()
}

fn carriers(value: &Json) -> BTreeMap<SurrogateText, Vec<String>> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .map(|(path, commits)| (SurrogateText::from(path.as_str()), texts(commits)))
        .collect()
}

fn unread(subject: Unread) -> Json {
    json!({"unread": subject.0})
}

fn brought(found: &Brought) -> Json {
    let added: Vec<Json> = found
        .added
        .iter()
        .map(|(path, blob)| json!([shown(path), blob]))
        .collect();
    json!({"commit": found.commit, "added": added, "changed": shown_all(&found.changed), "parentless": found.parentless})
}

fn finding(value: &Json) -> Finding {
    let mut whole = json!({"signature_id": "x", "category": "c", "severity": "high", "path": "", "description": "", "remediation": "manual",
        "confidence": "confirmed", "related_paths": [], "payload_paths": [], "refs": [], "composed_evidence": false, "advisory_only": false, "also_reads": []});
    for (key, field) in value.as_object().into_iter().flatten() {
        whole[key] = field.clone();
    }
    serde_json::from_value(whole).expect("a finding")
}

fn walk(value: &Json) -> Walk<'_> {
    match value.as_str().unwrap_or_default() {
        "" => Walk::FromHead,
        "every" => Walk::EveryBranch,
        start => Walk::From(start),
    }
}

fn delivery_answer(repo: &GitRepo<'_>, case: &Json) -> Json {
    let path = || SurrogateText::from(text(&case["path"]));
    match case["op"].as_str().unwrap_or_default() {
        "history_of" => delivery::history_of(repo, &path(), walk(&case["walk"]))
            .map_or_else(unread, |found| json!(found)),
        "came_after" => json!(delivery::came_after(
            repo,
            &path(),
            &texts(&case["forms"]),
            &text(&case["start"])
        )),
        "files_naming" => json!(delivery::files_naming(repo, &paths(&case["paths"])).map(
            |found| {
                found
                    .iter()
                    .map(|(path, naming)| {
                        (
                            path.with_surrogates_replaced(),
                            naming
                                .iter()
                                .map(SurrogateText::with_surrogates_replaced)
                                .collect::<Vec<_>>(),
                        )
                    })
                    .collect::<BTreeMap<_, _>>()
            }
        )),
        "commits_carrying" => {
            let carrying = texts(&case["carrying"]);
            let carries =
                |commit: &str, _: &SurrogateText| carrying.iter().any(|held| held == commit);
            delivery::commits_carrying(repo, &path(), &carries)
                .map_or_else(unread, |found| json!(found))
        }
        "first_carriers" => delivery::first_carriers(repo, &carriers(&case["carriers"]))
            .map_or_else(unread, |found| ordered(&found)),
        "add_first_carriers" => {
            let (mut deliveries, mut missed) = (ordered_from(&case["deliveries"]), Vec::new());
            delivery::add_first_carriers(
                repo,
                &carriers(&case["carriers"]),
                &mut deliveries,
                &mut missed,
            );
            json!({"deliveries": ordered(&deliveries), "unread": missed})
        }
        "brought_by" => delivery::brought_by(repo, &text(&case["commit"]))
            .map_or_else(unread, |found| brought(&found)),
        "origin_of" => {
            let deliveries = ordered_from(&case["deliveries"]);
            let mut known = BTreeMap::new();
            delivery::brought_by_each(
                repo,
                &deliveries
                    .iter()
                    .map(|(commit, _)| commit.clone())
                    .collect::<Vec<_>>(),
                &mut known,
            );
            let found = delivery::origin_of(&path(), &deliveries, &known);
            let each: BTreeMap<&String, Json> = known
                .iter()
                .map(|(commit, found)| (commit, found.as_ref().map_or(Json::Null, brought)))
                .collect();
            json!({"commit": found.commit, "payloads": shown_all(&found.payloads), "unread": found.unread, "brought": each})
        }
        "born_at_merge" => {
            let asked: BTreeSet<SurrogateText> = paths(&case["paths"]).into_iter().collect();
            delivery::born_at_merge(repo, &text(&case["commit"]), &asked)
                .map_or_else(unread, |born| {
                    shown_all(&born.into_iter().collect::<Vec<_>>())
                })
        }
        "delivery_subtree" => delivery::delivery_subtree(repo, &text(&case["commit"]), &path())
            .map_or_else(unread, |tree| {
                json!(tree.map(|tree| tree.with_surrogates_replaced()))
            }),
        "swept_by" => delivery::swept_by(
            repo,
            &text(&case["commit"]),
            &paths(&case["related"]),
            &paths(&case["anchors"]),
        )
        .map_or_else(unread, |taken| shown_all(&taken)),
        "confirmed_commits" => {
            let findings: Vec<Finding> = case["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .map(finding)
                .collect();
            Json::Array(
                delivery::confirmed_commits(&findings)
                    .into_iter()
                    .map(|(f, anchors)| json!([f.commit_sha, shown_all(&anchors)]))
                    .collect(),
            )
        }
        "sweep_merges" => {
            let findings: Vec<Finding> = case["findings"]
                .as_array()
                .into_iter()
                .flatten()
                .map(finding)
                .collect();
            let out = delivery::sweep_merges(repo, &findings);
            json!({"swept": ordered(&out.swept), "payload": ordered(&out.payload), "left_to_ask": ordered(&out.left_to_ask), "failed": out.failed})
        }
        other => json!({"error": other}),
    }
}

fn preserve_answer(checkout: Checkout<'_>, case: &Json) -> Json {
    if case["op"] == "can_hold" {
        return json!(preserve::can_hold(&checkout));
    }
    let marker = text(&case["confirms"]).into_bytes();
    let confirms = move |data: &[u8], _: &[u8], _: bool| {
        !marker.is_empty()
            && data
                .windows(marker.len())
                .any(|window| window == marker.as_slice())
    };
    let remembered = case["remembered"]
        .is_array()
        .then(|| bytes(&case["remembered"]));
    let named = Named {
        condemned: bytes(&case["condemned"]),
        removed: bytes(&case["removed"]),
        cleaned: bytes(&case["cleaned"]),
        unread: bytes(&case["unread"]),
    };
    let limit = case["limit"].as_u64().unwrap_or(preserve::MAX_SAVED_BYTES);
    match preserve::preserve(
        checkout,
        remembered.as_deref(),
        &named,
        Some(&confirms),
        limit,
        &text(&case["stamp"]),
    ) {
        Ok(done) => {
            json!({"branch": done.branch, "files": done.files, "reason": done.reason, "blocked": done.blocked, "withheld": done.withheld,
            "unsaved": done.unsaved, "unread": done.unread, "note": done.note()})
        }
        Err(error) => json!({"raised": error.to_string()}),
    }
}

fn main() {
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let case: Json = serde_json::from_str(&line.expect("a line")).expect("a request");
        let env: BTreeMap<OsString, OsString> = case["env"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(key, value)| (key.into(), text(value).into()))
            .collect();
        let folders = Folders {
            empty_hooks: PathBuf::from(text(&case["hooks"])),
            neutral: PathBuf::from(text(&case["neutral"])),
        };
        let git = Git::new(folders, env);
        let repo = PathBuf::from(text(&case["repo"]));
        let scratch = Scratch::new(
            PathBuf::from(text(&case["scratch"])),
            PathBuf::from(text(&case["scratch"])).join("kept"),
        );
        let answer = if matches!(case["op"].as_str(), Some("preserve" | "can_hold")) {
            preserve_answer(
                Checkout {
                    git: &git,
                    repo: &repo,
                    scratch: &scratch,
                },
                &case,
            )
        } else {
            delivery_answer(&GitRepo::new(&repo, &git, None), &case)
        };
        scratch.release();
        writeln!(out, "{answer}").expect("written");
    }
}
