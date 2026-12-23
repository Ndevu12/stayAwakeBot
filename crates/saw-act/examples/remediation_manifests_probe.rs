//! Answers one JSON request a line about the manifests and installed trees a remediation rewrites
//! or removes under a root, and prints each answer with paths relative to that root, every name kept whole.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use saw_act::remediation::installed::{self, Report};
use saw_act::remediation::manifest;
use saw_model::finding::Finding;
use saw_platform::env::Environment;
use saw_platform::files::{path_of_text, path_text};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::dumps;

fn text(value: Option<Value>) -> SurrogateText {
    value.and_then(|value| value.to_surrogate_text()).unwrap_or_else(|| SurrogateText::from(""))
}

fn texts(value: Option<Value>) -> Vec<SurrogateText> {
    value.and_then(|value| value.as_list().map(|items| items.iter().map(|item| text(Some(item))).collect())).unwrap_or_default()
}

fn names(value: Option<Value>) -> BTreeSet<SurrogateText> {
    texts(value).into_iter().collect()
}

const FINDING: &str = r#"{"signature_id": "dep", "category": "c", "severity": "high", "path": "p", "description": "d", "remediation": "manual", "line": null, "evidence": null, "vector": null, "confidence": "confirmed", "related_paths": [], "payload_paths": [], "commit_sha": null, "refs": [], "composed_evidence": false, "advisory_only": false, "fix_advice": null, "fixed_version": null, "dependency_state": null, "fix_command": null, "package": null, "package_name": null, "reference": null, "also_reads": []}"#;

/// Read each finding's path, package, package name and dependency state, every name kept whole.
fn findings(value: Option<Value>) -> Vec<Finding> {
    let Some(items) = value.and_then(|value| value.as_list().cloned()) else { return Vec::new() };
    items
        .iter()
        .map(|item| {
            let mut finding: Finding = serde_json::from_str(FINDING).unwrap();
            let field = |name: &str| item.get(name).and_then(|value| value.to_surrogate_text());
            finding.path = field("path").unwrap_or_else(|| SurrogateText::from(""));
            finding.package_name = field("package_name");
            finding.package = field("package").map(|package| package.as_replaced_str().into_owned());
            finding.dependency_state = field("dependency_state").map(|state| state.as_replaced_str().into_owned());
            finding
        })
        .collect()
}

fn shown(text: SurrogateText) -> Value {
    Value::text(text)
}

fn list(items: impl IntoIterator<Item = SurrogateText>) -> Value {
    Value::list(items.into_iter().map(shown).collect())
}

fn sorted(paths: &[PathBuf], root: &Path) -> Value {
    let mut relative: Vec<SurrogateText> = paths.iter().map(|path| path_text(path.strip_prefix(root).unwrap_or(path))).collect();
    relative.sort();
    list(relative)
}

fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::map(entries.into_iter().map(|(key, value)| (Value::plain_text(key), value)).collect())
}

fn count(number: usize) -> Value {
    Value::Integer(i64::try_from(number).unwrap_or_default())
}

fn report(done: &Report, root: &Path) -> Value {
    map(vec![
        ("removed_trees", count(done.removed_trees)),
        ("removed_builds", list(done.removed_builds.iter().map(SurrogateText::from))),
        ("removed_lockfiles", sorted(&done.removed_lockfiles, root)),
        ("not_removed", sorted(&done.not_removed, root)),
        ("unreadable", sorted(&done.unreadable, root)),
        ("operator_kept", list(done.operator_kept.clone())),
        ("keep_unmatched", list(done.keep_unmatched.clone())),
        ("acted", Value::Bool(done.acted())),
        ("note", shown(done.note())),
    ])
}

fn or_error<T>(done: io::Result<T>, answer: impl FnOnce(T) -> Value) -> Value {
    done.map_or_else(|_| map(vec![("error", Value::Bool(true))]), answer)
}

fn answer(request: &Value) -> Value {
    let field = |name: &str| request.get(name).filter(|value| !matches!(value, Value::Null));
    let root = path_of_text(&text(field("root"))).unwrap_or_default();
    let keep = texts(field("keep"));
    let at = |name: &str| root.join(path_of_text(&text(field(name))).unwrap_or_default());
    match text(field("op")).as_replaced_str().as_ref() {
        "drop_from_manifest" => {
            manifest::drop_from_manifest(&text(field("text")).as_replaced_str(), &names(field("names"))).map_or(Value::Null, |out| Value::plain_text(&out))
        }
        "declared_malicious" => Value::map(
            manifest::declared_malicious(&findings(field("findings")))
                .into_iter()
                .map(|(name, declared)| (shown(name), Value::list(vec![list(declared.versions.iter().map(SurrogateText::from)), list(declared.manifests)])))
                .collect(),
        ),
        "dropping" => Value::map(
            manifest::dropping(&findings(field("findings")), &names(field("chosen"))).into_iter().map(|(path, named)| (shown(path), list(named))).collect(),
        ),
        "manifests_cleared" => list(manifest::manifests_cleared(&root, &findings(field("findings")), &texts(field("rewritten")))),
        "manifests" => sorted(&manifest::manifests(&root), &root),
        "proposed_text" => manifest::proposed_text(&root, &text(field("relative")), &names(field("names"))).map_or(Value::Null, |out| Value::plain_text(&out)),
        "drop_dependencies" => {
            let within: Option<BTreeMap<SurrogateText, BTreeSet<SurrogateText>>> =
                field("within").and_then(|within| within.as_map().map(|entries| entries.iter().map(|(path, named)| (text(Some(path)), names(Some(named)))).collect()));
            list(manifest::drop_dependencies(&root, &names(field("names")), within.as_ref()))
        }
        "kept_paths" => sorted(&installed::kept_paths(&root, &keep), &root),
        "unmatched_keep" => list(installed::unmatched_keep(&root, &keep)),
        "kept_by_operator" => Value::Bool(installed::kept_by_operator(&at("path"), &root, &keep)),
        "holds_a_kept_path" => Value::Bool(installed::holds_a_kept_path(&at("path"), &root, &keep)),
        "build_output_dirs" => sorted(&installed::build_output_dirs(&root, &keep), &root),
        "derived_paths" => {
            let mut unreadable = Vec::new();
            let found = installed::derived_paths(&root, &mut unreadable, &keep);
            Value::list(vec![sorted(&found, &root), sorted(&unreadable, &root)])
        }
        "remove_confirmed" => {
            let lockfile_roots: Vec<_> = field("lockfile_root").map(|_| at("lockfile_root")).into_iter().collect();
            let remove_lockfiles = !matches!(field("remove_lockfiles"), Some(Value::Bool(false)));
            or_error(installed::remove_confirmed(&root, &keep, remove_lockfiles, &lockfile_roots), |done| report(&done, &root))
        }
        "remove_generated" => {
            let confirmed: Vec<PathBuf> = texts(field("confirms")).iter().filter_map(path_of_text).map(|path| root.join(path)).collect();
            let confirms = |path: &Path| confirmed.iter().any(|named| named == path);
            let reader: Option<&dyn Fn(&Path) -> bool> = field("confirms").is_some().then_some(&confirms);
            let tracked = texts(field("tracked"));
            let mut left = Vec::new();
            or_error(installed::remove_generated(&at("tree"), &root, &tracked, &keep, reader, Some(&mut left)), |gone| {
                Value::list(vec![Value::Bool(gone), sorted(&left, &root)])
            })
        }
        "remove_lockfiles_of" => or_error(installed::remove_lockfiles_of(&root, &keep), |gone| sorted(&gone, &root)),
        "lockfiles_under" => sorted(&installed::lockfiles_under(&root), &root),
        "lockfile_stays" => {
            let variables = field("env")
                .and_then(|env| {
                    env.as_map().map(|entries| entries.iter().map(|(name, value)| (text(Some(name)).as_replaced_str().into_owned(), text(Some(value)).as_replaced_str().into_owned())).collect())
                })
                .unwrap_or_default();
            Value::Bool(installed::lockfile_stays(&Environment::from_variables(variables)))
        }
        _ => Value::Null,
    }
}

fn main() {
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for line in io::stdin().lock().lines() {
        let request = loads(&line.unwrap()).unwrap();
        writeln!(out, "{}", dumps(&answer(&request)).unwrap()).unwrap();
    }
}
