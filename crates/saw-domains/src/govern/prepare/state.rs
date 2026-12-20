//! Records a judged replay in the holding folder for `saw govern apply` to write.

use std::fs;
use std::path::Path;

use saw_git::governed::Replayed;
use saw_git::governed::holding::{STATE, STATE_BEING_WRITTEN};
use saw_git::governed::listings::IndexEntry;
use saw_git::governed::written::hex_sha256;
use saw_platform::os_text::os_text;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_escape::decoded;
use saw_utils::json::value_writing::dumps;
use saw_utils::encodings::hex::lower_hex;

const SCHEMA: i64 = 1;
const REPLAYED: &str = "replayed";

/// What a judgement adds to the record.
pub struct Judged {
    pub releasable: bool,
    pub verdict: String,
    pub asks: bool,
    pub clean_mark: Option<String>,
    pub applied_mark: Option<String>,
    pub written: Vec<(Vec<u8>, String)>,
    pub let_in: Vec<(Vec<u8>, String, String)>,
    pub policy: Option<String>,
    pub moved_to: String,
}

fn texts(values: &[&str]) -> Value {
    Value::list(values.iter().map(|value| Value::plain_text(value)).collect())
}

/// Write bytes as text, each byte that is not UTF-8 kept in a lone surrogate.
fn exact(bytes: &[u8]) -> Value {
    Value::text(decoded(bytes))
}

/// Write a folder as text, byte for byte.
fn place(folder: &Path) -> Value {
    Value::text(os_text(folder.as_os_str()))
}

fn optional(value: &Option<String>) -> Value {
    value.as_deref().map_or(Value::Null, Value::plain_text)
}

fn entries(found: &[IndexEntry]) -> Value {
    Value::list(found.iter().map(|(mode, oid, stage)| Value::list(vec![exact(mode), exact(oid), exact(stage)])).collect())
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
    let hex = |bytes: &Option<Vec<u8>>| bytes.as_ref().map_or(Value::Null, |bytes| Value::plain_text(&lower_hex(&bytes)));
    let pairs: Vec<(&str, Value)> = vec![
        ("schema", Value::Integer(SCHEMA)),
        ("state_id", Value::plain_text(state_id)),
        ("mode", Value::plain_text(REPLAYED)),
        ("releasable", Value::Bool(judged.releasable)),
        ("commit", Value::plain_text(&commit)),
        ("paths", Value::list(result.files.iter().filter(|change| !change.mode.is_empty()).map(|change| exact(&change.path)).collect())),
        ("verdict", Value::plain_text(&judged.verdict)),
        ("asks", Value::Bool(judged.asks)),
        ("top", place(&top)),
        ("git_dir", place(&holding.location.git_dir)),
        ("holding", place(&holding.bare)),
        ("files_after", Value::plain_text(&result.files_after)),
        ("files", Value::list(result.files.iter().map(|change| Value::list(vec![exact(&change.path), Value::plain_text(&change.mode), Value::plain_text(&change.blob)])).collect())),
        ("before", Value::map(result.files.iter().map(|change| (exact(&change.path), Value::plain_text(&state_of(&top.join(saw_git::governed::written::native(&change.path).unwrap_or_default()))))).collect())),
        ("index", Value::list(result.index.iter().map(|change| Value::list(vec![exact(&change.path), entries(&change.before), entries(&change.after)])).collect())),
        ("refs", Value::list(result.refs.iter().map(|change| Value::list(vec![exact(&change.name), Value::plain_text(&change.new), Value::plain_text(&change.old)])).collect())),
        ("head_before", Value::plain_text(&holding.head)),
        ("head_after", Value::plain_text(&result.head)),
        ("state_removed", texts(&result.state_removed.iter().map(String::as_str).collect::<Vec<_>>())),
        ("stash_log", hex(&result.stash_log)),
        ("base", Value::plain_text(&holding.base)),
        ("pseudo_refs", Value::list(result.pseudo_refs.iter().map(|(ref_name, value)| texts(&[ref_name, value])).collect())),
        ("fetch_head", hex(&result.fetch_head)),
        ("clean_mark", optional(&judged.clean_mark)),
        ("applied_mark", optional(&judged.applied_mark)),
        ("written", Value::map(judged.written.iter().map(|(path, digest)| (exact(path), Value::plain_text(digest))).collect())),
        ("let_in", Value::list(judged.let_in.iter().map(|(path, mode, oid)| Value::list(vec![exact(path), Value::plain_text(mode), Value::plain_text(oid)])).collect())),
        ("policy", optional(&judged.policy)),
        ("moved_to", Value::plain_text(&judged.moved_to)),
    ];
    let body = Value::map(pairs.into_iter().map(|(key, value)| (Value::plain_text(key), value)).collect());
    let written = dumps(&body)?;
    let temporary = into.join(STATE_BEING_WRITTEN);
    fs::write(&temporary, written).ok()?;
    fs::rename(&temporary, into.join(STATE)).ok()
}
