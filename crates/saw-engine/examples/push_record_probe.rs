//! Read push-record cases as JSON lines and print how saw-engine answers each: a version's key, a
//! record's path, and a record loaded, changed and saved. Used to compare with `main`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use saw_engine::ledger::push_record::{LoadProblem, MAX_RECORD_NESTING, PushRecord, SaveError, version_key};
use saw_engine::policy::{AdvisoryDatabase, BuildIdentity, PolicyFingerprint, PolicyRequest, Switches, resolve};
use saw_platform::env::Environment;
use saw_git::{Folders, Git, Pass};
use saw_engine::records::Records;
use saw_platform::sandbox::stores::Stores;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::dumps;

fn field(case: &Value, name: &str) -> Value {
    case.as_map().and_then(|entries| entries.iter().find(|(key, _)| key.as_text() == Some(name)).map(|(_, value)| value)).unwrap_or(Value::Null)
}

fn text(case: &Value, name: &str) -> SurrogateText {
    field(case, name).to_surrogate_text().unwrap_or(SurrogateText::Text(String::new()))
}

#[cfg(unix)]
fn path(case: &Value, name: &str) -> PathBuf {
    saw_platform::files::path_of_text(&text(case, name)).unwrap_or_default()
}

#[cfg(not(unix))]
fn path(case: &Value, name: &str) -> PathBuf {
    PathBuf::from(text(case, name).with_surrogates_replaced())
}

fn shown(path: &Path) -> Value {
    Value::Text(path.display().to_string())
}

fn environment(case: &Value) -> BTreeMap<String, String> {
    field(case, "inherited").as_map().into_iter().flat_map(|entries| entries.iter())
        .filter_map(|(key, value)| Some((key.as_text()?.to_string(), value.as_text()?.to_string()))).collect()
}

fn fingerprints(work: &Path) -> [PolicyFingerprint; 2] {
    let config = work.join("policy.yml");
    fs::write(&config, "settings:\n  max_file_bytes: 1000\n").expect("the policy file is written");
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: work, acts_on: "the current repository", switches: Switches::default() };
    let policy = resolve(&request).policy.expect("a policy");
    ["1", "2"].map(|digit| {
        let build = BuildIdentity::from_commit(&digit.repeat(40)).expect("a commit");
        policy.fingerprint(&build, &AdvisoryDatabase::Absent).expect("a fingerprint")
    })
}

fn record_path(case: &Value) -> Value {
    let stores_env = Environment::from_variables(environment(case));
    let git_dir = path(case, "git_dir");
    let Some(removed) = field(case, "in_removed_folder").as_text().map(PathBuf::from) else {
        return shown(&Stores::new(&stores_env).push_record(&git_dir));
    };
    let back = std::env::current_dir().expect("the probe's folder");
    std::env::set_current_dir(&removed).expect("the folder to remove");
    fs::remove_dir(&removed).expect("the folder is removed");
    let named = Stores::new(&stores_env).push_record(&git_dir);
    std::env::set_current_dir(back).expect("the probe's folder again");
    shown(&named)
}

fn cycle(case: &Value, policies: &[PolicyFingerprint; 2]) -> Value {
    let inherited = environment(case);
    let folders = Folders { empty_hooks: path(case, "hooks"), neutral: path(case, "neutral") };
    let git = Git::new(folders, saw_platform::env::os_variables_from(&inherited));
    let stores_env = Environment::from_variables(inherited);
    let stores = Stores::new(&stores_env);
    let folder = stores.records_folder();
    let pass = Pass::default();
    let records = Records::new(&folder, &git).within(&pass);
    let policy = match field(case, "policy").as_text() {
        Some("a") => Some(&policies[0]),
        Some("b") => Some(&policies[1]),
        _ => None,
    };
    let loaded = PushRecord::load(&records, stores.push_record(&path(case, "git_dir")), policy);
    let mut record = loaded.record;
    let read = record.written_form().map_or(Value::Null, Value::Text);
    let verified = record.verified_count() as i64;
    if let Value::List(pending) = field(case, "pending") {
        record.pending = pending.iter().collect();
    }
    if let Value::List(unlisted) = field(case, "unlisted") {
        record.unlisted = unlisted.iter().collect();
    }
    if let Value::List(marks) = field(case, "mark") {
        for mark in marks.iter() {
            let (Some(path), Some(oid)) = (mark.as_list().and_then(|m| m.get(0)), mark.as_list().and_then(|m| m.get(1))) else { continue };
            record.mark_verified(&path.to_surrogate_text().unwrap_or(SurrogateText::Text(String::new())), &oid.to_surrogate_text().unwrap_or(SurrogateText::Text(String::new())));
        }
    }
    let named = |name: &str| Value::Text(name.to_string());
    let saved = match field(case, "save") {
        Value::Bool(true) => match record.save(&records) {
            Ok(()) => Value::Bool(true),
            Err(SaveError::NotKept(not_kept)) => Value::list(vec![named("not kept"), named(&not_kept.to_string())]),
            Err(SaveError::NotJson { which }) => Value::list(vec![named("not json"), named(which)]),
            Err(SaveError::NotWritten(_)) => Value::list(vec![named("not written")]),
        },
        _ => Value::Null,
    };
    let problem = match loaded.problem {
        None => Value::Null,
        Some(LoadProblem::NotKept(not_kept)) => Value::list(vec![named("not kept"), named(&not_kept.to_string())]),
        Some(LoadProblem::Unreadable(reason)) => Value::list(vec![named("unreadable"), named(&format!("{reason:?}"))]),
    };
    Value::map(vec![
        (named("path"), shown(record.path())),
        (named("loaded"), read),
        (named("verified"), Value::Integer(verified)),
        (named("problem"), problem),
        (named("saved"), saved),
        (named("verified_after"), Value::Integer(record.verified_count() as i64)),
    ])
}

fn main() -> Result<(), String> {
    let mut out = io::stdout();
    let mut policies: Option<[PolicyFingerprint; 2]> = None;
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let case = loads(&line).map_err(|e| e.to_string())?;
        let answer = match field(&case, "op").as_text() {
            Some("fingerprints") => {
                let made = policies.get_or_insert_with(|| fingerprints(&path(&case, "work")));
                Value::list(made.iter().map(|policy| Value::Text(policy.as_text().to_string())).collect())
            }
            Some("version_key") => version_key(&text(&case, "path"), &text(&case, "oid")).map_or(Value::Null, Value::Text),
            Some("record_path") => record_path(&case),
            Some("limit") => Value::Integer(MAX_RECORD_NESTING as i64),
            _ => {
                let made = policies.get_or_insert_with(|| fingerprints(&path(&case, "work")));
                cycle(&case, made)
            }
        };
        writeln!(out, "{}", dumps(&answer).ok_or("an answer JSON cannot hold")?).map_err(|e| e.to_string())?;
    }
    Ok(())
}
