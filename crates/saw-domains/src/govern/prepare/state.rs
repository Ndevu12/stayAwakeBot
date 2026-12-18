//! Records a judged replay in the holding folder for `saw govern apply` to write.

use std::fs;
use std::path::Path;

use saw_git::governed::Replayed;
use saw_git::governed::holding::{STATE, STATE_BEING_WRITTEN};
use saw_git::governed::listings::IndexEntry;
use saw_git::governed::written::hex_sha256;
use saw_utils::data_value::Value;
use saw_utils::json::writing::{Style, to_string};

const SCHEMA: i64 = 1;
const REPLAYED: &str = "replayed";

/// What a judgement adds to the record.
pub struct Judged {
    pub releasable: bool,
    pub verdict: String,
    pub asks: bool,
    pub clean_mark: Option<String>,
    pub applied_mark: Option<String>,
    pub written: Vec<(String, String)>,
    pub let_in: Vec<(String, String, String)>,
    pub policy: Option<String>,
    pub moved_to: String,
}

fn text(value: &str) -> Value {
    Value::Text(value.to_string())
}

fn texts(values: &[&str]) -> Value {
    Value::list(values.iter().map(|value| text(value)).collect())
}

fn name(path: &[u8]) -> String {
    String::from_utf8_lossy(path).into_owned()
}

fn optional(value: &Option<String>) -> Value {
    value.as_deref().map_or(Value::Null, text)
}

fn entries(found: &[IndexEntry]) -> Value {
    Value::list(found.iter().map(|(mode, oid, stage)| texts(&[&name(mode), &name(oid), &name(stage)])).collect())
}

/// Describe what a path holds now: absent, a folder, or the digest of a file or a link's target.
fn state_of(path: &Path) -> String {
    let Ok(found) = fs::symlink_metadata(path) else { return "absent".into() };
    if found.is_dir() {
        return "folder".into();
    }
    if found.file_type().is_symlink() {
        return fs::read_link(path).map(|target| hex_sha256(target.as_os_str().as_encoded_bytes())).unwrap_or_default();
    }
    if !found.is_file() {
        return String::new();
    }
    fs::read(path).map(|data| hex_sha256(&data)).unwrap_or_default()
}

/// Write the record of a judged replay into the holding folder, None when it could not be written.
pub fn write_replayed_state(into: &Path, result: &Replayed, state_id: &str, judged: &Judged) -> Option<()> {
    let holding = &result.holding;
    let top = holding.location.work_tree.clone().unwrap_or_else(|| holding.work.clone());
    let commit = if judged.moved_to.is_empty() { result.files_after.clone() } else { judged.moved_to.clone() };
    let hex = |bytes: &Option<Vec<u8>>| bytes.as_ref().map_or(Value::Null, |bytes| text(&bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>()));
    let pairs: Vec<(&str, Value)> = vec![
        ("schema", Value::Integer(SCHEMA)),
        ("state_id", text(state_id)),
        ("mode", text(REPLAYED)),
        ("releasable", Value::Bool(judged.releasable)),
        ("commit", text(&commit)),
        ("paths", Value::list(result.files.iter().filter(|change| !change.mode.is_empty()).map(|change| text(&name(&change.path))).collect())),
        ("verdict", text(&judged.verdict)),
        ("asks", Value::Bool(judged.asks)),
        ("top", text(&top.to_string_lossy())),
        ("git_dir", text(&holding.location.git_dir.to_string_lossy())),
        ("holding", text(&holding.bare.to_string_lossy())),
        ("files_after", text(&result.files_after)),
        ("files", Value::list(result.files.iter().map(|change| texts(&[&name(&change.path), &change.mode, &change.blob])).collect())),
        ("before", Value::map(result.files.iter().map(|change| (text(&name(&change.path)), text(&state_of(&top.join(saw_git::governed::written::native(&change.path).unwrap_or_default()))))).collect())),
        ("index", Value::list(result.index.iter().map(|change| Value::list(vec![text(&name(&change.path)), entries(&change.before), entries(&change.after)])).collect())),
        ("refs", Value::list(result.refs.iter().map(|change| texts(&[&change.name, &change.new, &change.old])).collect())),
        ("head_before", text(&holding.head)),
        ("head_after", text(&result.head)),
        ("state_removed", texts(&result.state_removed.iter().map(String::as_str).collect::<Vec<_>>())),
        ("stash_log", hex(&result.stash_log)),
        ("base", text(&holding.base)),
        ("pseudo_refs", Value::list(result.pseudo_refs.iter().map(|(ref_name, value)| texts(&[ref_name, value])).collect())),
        ("fetch_head", hex(&result.fetch_head)),
        ("clean_mark", optional(&judged.clean_mark)),
        ("applied_mark", optional(&judged.applied_mark)),
        ("written", Value::map(judged.written.iter().map(|(path, digest)| (text(path), text(digest))).collect())),
        ("let_in", Value::list(judged.let_in.iter().map(|(path, mode, oid)| texts(&[path, mode, oid])).collect())),
        ("policy", optional(&judged.policy)),
        ("moved_to", text(&judged.moved_to)),
    ];
    let body = Value::map(pairs.into_iter().map(|(key, value)| (text(key), value)).collect());
    let written = to_string(&body, Style::LINE).ok()?;
    let temporary = into.join(STATE_BEING_WRITTEN);
    fs::write(&temporary, written).ok()?;
    fs::rename(&temporary, into.join(STATE)).ok()
}
