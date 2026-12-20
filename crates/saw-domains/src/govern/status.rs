//! The durable per-folder record of a govern check the editor reads: checking, held, applied, or
//! finished without applying, with the verdict, the reasons and the step.

use std::path::{Path, PathBuf};

use saw_engine::records::Records;
use saw_platform::os_text::os_text;
use saw_platform::sandbox::write::{AtALink, Mode};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::json::writing::{Style, to_string};

use super::held::absolute;
use super::held_commands::folder_key;
use super::recorded_names::name_value;

const MOST_BYTES: u64 = 1 << 20;

/// Where one folder's record lives, and how records are written.
pub struct StatusRecords<'a> {
    pub records: &'a Records<'a>,
    pub folder: PathBuf,
}

impl StatusRecords<'_> {
    /// Name the record of an open folder.
    pub fn path(&self, repo: &Path) -> PathBuf {
        self.folder.join(format!("{}.json", folder_key(&absolute(repo))))
    }

    /// Record where a check for a folder is: its phase, with the verdict, reasons and step when
    /// there are any. A write that fails is skipped.
    pub fn write(&self, repo: &Path, phase: &str, verdict: Option<&str>, reasons: &[String], step: Option<&str>) {
        self.write_with(repo, phase, verdict, reasons, step, None);
    }

    /// Record that a checked update is being written into a folder: the commit it was on, the
    /// commit it brings and the paths it writes.
    pub fn write_applying(&self, repo: &Path, base: &str, commit: &str, paths: &[Vec<u8>]) {
        let applying = Value::map(vec![
            entry("base", Value::Text(base.into())),
            entry("commit", Value::Text(commit.into())),
            entry("paths", Value::list(paths.iter().map(|path| name_value(path)).collect())),
        ]);
        self.write_with(repo, "checking", None, &[], Some("applying the checked update"), Some(applying));
    }

    fn write_with(&self, repo: &Path, phase: &str, verdict: Option<&str>, reasons: &[String], step: Option<&str>, applying: Option<Value>) {
        let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|since| since.as_millis() as i64).unwrap_or_default();
        let mut body = vec![
            entry("repo", Value::text(os_text(absolute(repo).as_os_str()))),
            entry("phase", Value::Text(phase.into())),
            entry("at", Value::Integer(at)),
            entry("reasons", Value::list(reasons.iter().map(|reason| Value::Text(reason.clone())).collect())),
        ];
        if let Some(verdict) = verdict.filter(|verdict| !verdict.is_empty()) {
            body.push(entry("verdict", Value::Text(verdict.into())));
        }
        if let Some(step) = step.filter(|step| !step.is_empty()) {
            body.push(entry("step", Value::Text(step.into())));
        }
        if let Some(applying) = applying {
            body.push(entry("applying", applying));
        }
        self.save(repo, body);
    }

    /// Add a held update's details to the folder's record when it says held.
    pub fn add_held_details(&self, repo: &Path, details: Vec<(String, Value)>) {
        let Some(record) = self.read(repo) else { return };
        let Some(entries) = record.as_map() else { return };
        if record.get("phase").as_ref().and_then(Value::as_text) != Some("held") {
            return;
        }
        let mut body: Vec<(Value, Value)> = entries.iter().collect();
        for (key, value) in details {
            match body.iter_mut().find(|(name, _)| name.as_text() == Some(key.as_str())) {
                Some(found) => found.1 = value,
                None => body.push(entry(&key, value)),
            }
        }
        self.save(repo, body);
    }

    /// Read the record of a folder, None when there is none.
    pub fn read(&self, repo: &Path) -> Option<Value> {
        let raw = self.records.read_back(&self.path(repo), MOST_BYTES, AtALink::Refuse).ok()??;
        loads(&String::from_utf8_lossy(&raw)).ok()
    }

    fn save(&self, repo: &Path, body: Vec<(Value, Value)>) {
        let Ok(text) = to_string(&Value::map(body), Style::LINE) else { return };
        if self.records.make_folder(&self.folder).is_ok() {
            let _ = self.records.replace(&self.path(repo), text.as_bytes(), Mode::AsAPlainWrite, AtALink::Refuse);
        }
    }
}

fn entry(key: &str, value: Value) -> (Value, Value) {
    (Value::Text(key.into()), value)
}
