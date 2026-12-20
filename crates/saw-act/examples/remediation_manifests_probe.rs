//! Answers one JSON request a line about the manifests and installed trees a remediation rewrites
//! or removes under a root, and prints each answer with paths relative to that root.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use saw_act::remediation::installed::{self, Report};
use saw_act::remediation::manifest;
use saw_model::finding::Finding;
use saw_platform::env::Environment;
use serde_json::{Value as Json, json};

fn texts(value: &Json) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn names(value: &Json) -> BTreeSet<String> {
    texts(value).into_iter().collect()
}

fn findings(value: &Json) -> Vec<Finding> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| serde_json::from_value(item.clone()).unwrap())
                .collect()
        })
        .unwrap_or_default()
}

fn relative(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned()
}

fn sorted(paths: &[PathBuf], root: &Path) -> Vec<String> {
    let mut shown: Vec<String> = paths.iter().map(|path| relative(path, root)).collect();
    shown.sort();
    shown
}

fn report(done: &Report, root: &Path) -> Json {
    json!({"removed_trees": done.removed_trees, "removed_builds": done.removed_builds,
           "removed_lockfiles": sorted(&done.removed_lockfiles, root), "not_removed": sorted(&done.not_removed, root),
           "unreadable": sorted(&done.unreadable, root), "operator_kept": done.operator_kept,
           "keep_unmatched": done.keep_unmatched, "acted": done.acted(), "note": done.note()})
}

fn answer(request: &Json) -> Json {
    let root = PathBuf::from(request["root"].as_str().unwrap_or_default());
    let keep = texts(&request["keep"]);
    let at = |field: &str| root.join(request[field].as_str().unwrap_or_default());
    match request["op"].as_str().unwrap_or_default() {
        "drop_from_manifest" => json!(manifest::drop_from_manifest(
            request["text"].as_str().unwrap_or_default(),
            &names(&request["names"])
        )),
        "declared_malicious" => json!(
            manifest::declared_malicious(&findings(&request["findings"]))
                .into_iter()
                .map(|(name, declared)| (name, json!([declared.versions, declared.manifests])))
                .collect::<BTreeMap<_, _>>()
        ),
        "dropping" => json!(manifest::dropping(
            &findings(&request["findings"]),
            &names(&request["chosen"])
        )),
        "manifests_cleared" => json!(manifest::manifests_cleared(
            &root,
            &findings(&request["findings"]),
            &texts(&request["rewritten"])
        )),
        "manifests" => json!(sorted(&manifest::manifests(&root), &root)),
        "proposed_text" => json!(manifest::proposed_text(
            &root,
            request["relative"].as_str().unwrap_or_default(),
            &names(&request["names"])
        )),
        "drop_dependencies" => {
            let within: Option<BTreeMap<String, BTreeSet<String>>> =
                request["within"].as_object().map(|within| {
                    within
                        .iter()
                        .map(|(path, named)| (path.clone(), names(named)))
                        .collect()
                });
            json!(manifest::drop_dependencies(
                &root,
                &names(&request["names"]),
                within.as_ref()
            ))
        }
        "kept_paths" => json!(sorted(&installed::kept_paths(&root, &keep), &root)),
        "unmatched_keep" => json!(installed::unmatched_keep(&root, &keep)),
        "kept_by_operator" => json!(installed::kept_by_operator(&at("path"), &root, &keep)),
        "holds_a_kept_path" => json!(installed::holds_a_kept_path(&at("path"), &root, &keep)),
        "build_output_dirs" => json!(sorted(&installed::build_output_dirs(&root, &keep), &root)),
        "derived_paths" => {
            let mut unreadable = Vec::new();
            let found = installed::derived_paths(&root, &mut unreadable, &keep);
            json!([sorted(&found, &root), sorted(&unreadable, &root)])
        }
        "remove_confirmed" => {
            let lockfile_root = request["lockfile_root"]
                .as_str()
                .map(|path| root.join(path));
            let remove_lockfiles = request["remove_lockfiles"].as_bool().unwrap_or(true);
            installed::remove_confirmed(&root, &keep, remove_lockfiles, lockfile_root.as_deref())
                .map_or(json!({"error": true}), |done| report(&done, &root))
        }
        "remove_generated" => {
            let confirmed = texts(&request["confirms"])
                .into_iter()
                .map(|path| root.join(path))
                .collect::<Vec<_>>();
            let confirms = |path: &Path| confirmed.iter().any(|named| named == path);
            let mut left = Vec::new();
            let reader: Option<&dyn Fn(&Path) -> bool> =
                request["confirms"].is_array().then_some(&confirms);
            installed::remove_generated(
                &at("tree"),
                &root,
                &texts(&request["tracked"]),
                &keep,
                reader,
                Some(&mut left),
            )
            .map_or(json!({"error": true}), |gone| {
                json!([gone, sorted(&left, &root)])
            })
        }
        "remove_lockfiles_of" => installed::remove_lockfiles_of(&root, &keep)
            .map_or(json!({"error": true}), |gone| json!(sorted(&gone, &root))),
        "lockfiles_under" => json!(sorted(&installed::lockfiles_under(&root), &root)),
        "lockfile_stays" => {
            let variables = request["env"]
                .as_object()
                .map(|env| {
                    env.iter()
                        .map(|(name, value)| {
                            (name.clone(), value.as_str().unwrap_or_default().to_string())
                        })
                        .collect()
                })
                .unwrap_or_default();
            json!(installed::lockfile_stays(&Environment::from_variables(
                variables
            )))
        }
        other => json!({"unknown": other}),
    }
}

fn main() {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in io::stdin().lock().lines() {
        let request: Json = serde_json::from_str(&line.unwrap()).unwrap();
        writeln!(out, "{}", answer(&request)).unwrap();
    }
}
