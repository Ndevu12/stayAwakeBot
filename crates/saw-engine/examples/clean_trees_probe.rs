//! Read cases for the record of trees checked clean as JSON lines and print how saw-engine answers
//! each: a clean key, and a record loaded, marked and saved, with what it then holds. Used to
//! compare with `main`.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use saw_engine::judge::{judge, Evidence, Judgement};
use saw_engine::ledger::clean_trees::{remember_clean, remember_not_clean, scanned_clean, CleanKey, CleanTrees, Remembered, SaveError, TreesRecord};
use saw_engine::ledger::record_file::LoadProblem;
use saw_engine::policy::{AdvisoryDatabase, BuildIdentity, PolicyFingerprint, PolicyRequest, Switches, resolve};
use saw_model::judgement::Source;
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

fn path_of(value: &Value) -> PathBuf {
    let text = value.to_surrogate_text().unwrap_or(SurrogateText::Text(String::new()));
    path_of_text(&text)
}

#[cfg(unix)]
fn path_of_text(text: &SurrogateText) -> PathBuf {
    saw_platform::files::path_of_text(text).unwrap_or_default()
}

#[cfg(not(unix))]
fn path_of_text(text: &SurrogateText) -> PathBuf {
    PathBuf::from(text.with_surrogates_replaced())
}

fn named(name: &str) -> Value {
    Value::Text(name.to_string())
}

fn fingerprint(work: &Path) -> PolicyFingerprint {
    let config = work.join("policy.yml");
    fs::write(&config, "settings:\n  max_file_bytes: 1000\n").expect("the policy file is written");
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: work, acts_on: "the current repository", switches: Switches::default() };
    let build = BuildIdentity::from_commit(&"1".repeat(40)).expect("a commit");
    resolve(&request).policy.expect("a policy").fingerprint(&build, &AdvisoryDatabase::Absent).expect("a fingerprint")
}

fn judged(read_errors: Vec<String>) -> Judgement {
    let evidence = Evidence {
        target: "probe".into(),
        source: Source::Local,
        by_matcher: HashMap::new(),
        matcher_order: Vec::new(),
        read_errors,
        coverage_notes: Vec::new(),
        merges_left_unchecked: Vec::new(),
        checkout: None,
        out_of_time: false,
        narrowed_to: Vec::new(),
        changes_since: None,
    };
    judge(evidence, &[], &[])
}

fn which(case: &Value) -> TreesRecord {
    if field(case, "which").as_text() == Some("settings-scans") { TreesRecord::SettingsScans } else { TreesRecord::ScanCache }
}

fn cycle(case: &Value, policy: &PolicyFingerprint) -> Value {
    let inherited: BTreeMap<String, String> = field(case, "inherited").as_map().into_iter().flat_map(|entries| entries.iter())
        .filter_map(|(key, value)| Some((key.as_text()?.to_string(), value.as_text()?.to_string()))).collect();
    let git = Git::new(Folders { empty_hooks: path_of(&field(case, "hooks")), neutral: path_of(&field(case, "neutral")) }, saw_platform::env::os_variables_from(&inherited));
    let environment = Environment::from_variables(inherited);
    let stores = Stores::new(&environment);
    let folder = stores.records_folder();
    let pass = Pass::default();
    let records = Records::new(&folder, &git).within(&pass);
    let key = CleanKey::of(field(case, "commit").as_text().unwrap_or_default(), Some(policy)).expect("a key");
    let which = which(case);
    let marks = field(case, "marks");
    let done: Vec<Remembered> = marks.as_list().into_iter().flat_map(|marks| marks.iter()).map(|mark| {
        let (root, how) = (path_of(&mark.as_list().and_then(|m| m.get(0)).unwrap_or(Value::Null)), mark.as_list().and_then(|m| m.get(1)));
        match how.as_ref().and_then(Value::as_text) {
            Some("clean") => remember_clean(&records, &stores, which, &root, &key, &judged(Vec::new())),
            Some("not verified") => remember_clean(&records, &stores, which, &root, &key, &judged(vec!["a.js: could not be read".into()])),
            _ => remember_not_clean(&records, &stores, which, &root),
        }
    }).collect();
    let marked = done.iter().map(|done| Value::Bool(matches!(done.written, Ok(true)))).collect();
    let saved = match done.iter().find_map(|done| done.written.as_ref().err()) {
        None => Value::Bool(true),
        Some(SaveError::NotKept(not_kept)) => Value::list(vec![named("not kept"), named(&not_kept.to_string())]),
        Some(SaveError::NotJson) => Value::list(vec![named("not json")]),
        Some(SaveError::NotWritten(_)) => Value::list(vec![named("not written")]),
    };
    let problem = match done.first().and_then(|done| done.problem.clone()) {
        None => Value::Null,
        Some(LoadProblem::NotKept(not_kept)) => Value::list(vec![named("not kept"), named(&not_kept.to_string())]),
        Some(LoadProblem::Unreadable(reason)) => Value::list(vec![named("unreadable"), named(&format!("{reason:?}"))]),
    };
    let asks = field(case, "asks");
    let holds = asks.as_list().into_iter().flat_map(|asks| asks.iter()).map(|root| Value::Bool(scanned_clean(&records, &stores, &path_of(&root), &key))).collect();
    let record = CleanTrees::load(&records, &stores, which).record;
    Value::map(vec![
        (named("problem"), problem),
        (named("marked"), Value::list(marked)),
        (named("saved"), saved),
        (named("written"), record.written_form().map_or(Value::Null, Value::Text)),
        (named("holds"), Value::list(holds)),
    ])
}

fn main() -> Result<(), String> {
    let mut out = io::stdout();
    let mut policy: Option<PolicyFingerprint> = None;
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let case = loads(&line).map_err(|e| e.to_string())?;
        let made = policy.get_or_insert_with(|| fingerprint(&path_of(&field(&case, "work"))));
        let answer = match field(&case, "op").as_text() {
            Some("key") => CleanKey::of(field(&case, "commit").as_text().unwrap_or_default(), Some(made)).map_or(Value::Null, |key| named(key.as_text())),
            _ => cycle(&case, made),
        };
        writeln!(out, "{}", dumps(&answer).ok_or("an answer JSON cannot hold")?).map_err(|e| e.to_string())?;
    }
    Ok(())
}
