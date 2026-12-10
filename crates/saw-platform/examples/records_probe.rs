//! Read record cases as JSON lines and print how `saw-platform` answers each: whether a place lies
//! inside a git repository, whether records are kept, what each read and write of a record does,
//! and what a run says about it. Used to compare with `main`.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use saw_platform::env::Environment;
use saw_platform::programs::git::inside_a_repository::{lies_inside_a_repository, marks_a_repository};
use saw_platform::programs::git::{Context, Folders, Git, Pass, Request};
use saw_platform::records::{NotKept, RecordError, Records};
use saw_platform::sandbox::stores::Stores;
use saw_platform::sandbox::write::{AtALink, Mode};
use serde_json::{json, Value};

const WRITTEN: &[u8] = b"written by saw";

/// The sentences a run says, each as often as main says it.
#[derive(Default)]
struct Teller {
    said: Vec<String>,
}

impl Teller {
    fn tell(&mut self, sentence: &str, once_per_run: bool) {
        if !once_per_run || !self.said.iter().any(|said| said == sentence) {
            self.said.push(sentence.to_string());
        }
    }

    fn not_kept(&mut self, not_kept: &NotKept, skipped_a_write: bool) -> Value {
        if let Some(notice) = &not_kept.git_notice {
            self.tell(&notice.sentence, notice.once_per_run);
        }
        if skipped_a_write {
            self.tell(not_kept.says(), true);
        }
        Value::String(not_kept.to_string())
    }

    fn refused(&mut self, error: &RecordError, skipped_a_write: bool) -> Value {
        match error {
            RecordError::NotKept(not_kept) => self.not_kept(not_kept, skipped_a_write),
            _ => Value::Null,
        }
    }
}

fn text_or_null(bytes: Option<Vec<u8>>) -> Value {
    bytes.map_or(Value::Null, |bytes| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
}

fn operations(records: &Records, record: &Path) -> Value {
    let mut teller = Teller::default();
    let mut out = Vec::new();
    let read_text = |teller: &mut Teller| match records.read_text(record) {
        Ok(text) => json!([text, null]),
        Err(error) => json!(["failed", teller.refused(&error, false)]),
    };
    out.push(read_text(&mut teller));
    for at_a_link in [AtALink::Refuse, AtALink::FollowTrusted] {
        for step in ["read_back", "replace", "read_back"] {
            out.push(match step {
                "replace" => match records.replace(record, WRITTEN, Mode::Set(0o600), at_a_link) {
                    Ok(()) => json!([true, null]),
                    Err(RecordError::NotKept(not_kept)) => json!([false, teller.not_kept(&not_kept, true)]),
                    Err(_) => json!(["not written", null]),
                },
                _ => match records.read_back(record, 64, at_a_link) {
                    Ok(bytes) => json!([text_or_null(bytes), null]),
                    Err(not_kept) => json!([null, teller.not_kept(&not_kept, false)]),
                },
            });
        }
    }
    out.push(read_text(&mut teller));
    let more = record.parent().unwrap_or(record).join("more");
    out.push(match records.make_folder(&more) {
        Ok(()) => json!(["made", null]),
        Err(error) => json!(["failed", teller.refused(&error, true)]),
    });
    json!({"steps": out, "said": teller.said})
}

fn pass_record(pass: &Pass) -> Value {
    let answers: BTreeMap<String, bool> = pass.answers().into_iter().map(|(k, v)| (k.display().to_string(), v)).collect();
    json!([answers, pass.stalled()])
}

/// Move into a folder and remove it. Takes the folder.
/// Returns the folder to come back to, or why it could not.
fn step_into_a_removed_folder(folder: &Path) -> Result<PathBuf, String> {
    let back = std::env::current_dir().map_err(|e| e.to_string())?;
    std::env::set_current_dir(folder).map_err(|e| e.to_string())?;
    std::fs::remove_dir(folder).map_err(|e| e.to_string())?;
    Ok(back)
}

fn main() -> Result<(), String> {
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let case: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let text = |key: &str| case[key].as_str().unwrap_or_default().to_string();
        let inherited: BTreeMap<String, String> = case["inherited"].as_object().into_iter().flatten()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect();
        let folders = Folders { empty_hooks: PathBuf::from(text("hooks")), neutral: PathBuf::from(text("neutral")) };
        let git = Git::new(folders, inherited.clone());
        let folder = Stores::new(&Environment::from_variables(inherited)).records_folder();
        let pass = Pass::default();
        let within = case["pass"].as_bool() == Some(true);
        let records = if within { Records::new(&folder, &git).within(&pass) } else { Records::new(&folder, &git) };
        let path = PathBuf::from(text("path"));
        let back = match case["in_removed_folder"].as_str() {
            Some(folder) => Some(step_into_a_removed_folder(Path::new(folder))?),
            None => None,
        };
        let answer = match text("op").as_str() {
            "inside" => {
                let inside = lies_inside_a_repository(&git, within.then_some(&pass), &path);
                json!([inside, marks_a_repository(&path), pass_record(&pass)])
            }
            "kept" => json!([records.kept().is_ok(), records.kept_for(&path).is_ok(), pass_record(&pass)]),
            "refused" => {
                let refused = git.run(&Request::new(Context::Untrusted, Some(&path), &["checkout", "x"]));
                json!(refused.err().and_then(|error| error.notice()).map(|notice| notice.sentence))
            }
            _ => operations(&records, &path),
        };
        if let Some(back) = back {
            std::env::set_current_dir(back).map_err(|e| e.to_string())?;
        }
        writeln!(out, "{answer}").map_err(|e| e.to_string())?;
    }
    Ok(())
}
