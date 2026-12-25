//! Reads what a recorded check holds into what the writers write: a replayed result, or an update a
//! command left in progress, each name and folder read back to its exact bytes.

use saw_git::governed::apply::Written;
use saw_git::governed::in_progress::{Arrived, Stopped};
use saw_git::governed::upstreams::Upstream;
use saw_git::governed::listings::IndexEntry;
use saw_utils::data_value::Value;

use super::super::recorded_names::{folder_path, name_bytes};
use super::{is_set, text};

/// Read the replayed result of a recorded check, None when a field is missing or not as written.
pub fn written_of(state: &Value) -> Option<Written> {
    let text = |key: &str| text(state, key);
    let folder = |key: &str| folder_path(&state.get(key)?);
    let stash_log = match state.get("stash_log") {
        Some(Value::Text(hex)) if !hex.is_empty() => Some(from_hex(&hex)?),
        _ => None,
    };
    let fetch_head = match state.get("fetch_head") {
        None | Some(Value::Null) => None,
        Some(found) => Some(from_hex(found.as_text()?)?),
    };
    Some(Written {
        top: folder("top")?,
        git_dir: folder("git_dir")?,
        holding: folder("holding")?,
        files_after: text("files_after")?,
        files: rows(&state.get("files")?)?.into_iter().map(|row| named_three(&row)).collect::<Option<_>>()?,
        before: texts_by_name(&state.get("before")?)?.into_iter().collect(),
        digests: texts_by_name(&state.get("written")?)?.into_iter().collect(),
        index: rows(&state.get("index")?)?.into_iter().map(|row| index_change(&row)).collect::<Option<_>>()?,
        refs: rows(&state.get("refs")?)?.into_iter().map(|row| three(&row)).collect::<Option<_>>()?,
        head_before: text("head_before")?,
        head_after: text("head_after")?,
        state_removed: rows(&state.get("state_removed")?)?.iter().map(|name| name.as_text().map(String::from)).collect::<Option<_>>()?,
        stash_log,
        base: text("base")?,
        pseudo_refs: match state.get("pseudo_refs") {
            None | Some(Value::Null) => Vec::new(),
            Some(found) => rows(&found)?.into_iter().map(|row| two(&row)).collect::<Option<_>>()?,
        },
        fetch_head,
        upstreams: match state.get("upstreams") {
            None | Some(Value::Null) => Vec::new(),
            Some(found) => rows(&found)?.into_iter().map(|row| three(&row).map(|(branch, remote, merge)| Upstream { branch, remote, merge })).collect::<Option<_>>()?,
        },
    })
}

/// Read the update a recorded check left in progress, None when a field is missing or not as written.
pub fn arrived_of(state: &Value) -> Option<Arrived> {
    let written = match state.get("written") {
        None | Some(Value::Null) => Vec::new(),
        Some(found) => texts_by_name(&found)?,
    };
    let stopped = match state.get("stopped") {
        None | Some(Value::Null) => None,
        Some(record) => Some(Stopped::from_record(&record)?),
    };
    state.get("refs")?.as_list()?;
    Some(Arrived {
        root: folder_path(&state.get("root")?)?,
        paths: rows(&state.get("paths")?)?.iter().map(name_bytes).collect::<Option<_>>()?,
        mode: text(state, "mode")?,
        commit: text(state, "commit")?,
        base: text(state, "base")?,
        head: text(state, "head")?,
        written,
        stopped,
        finished: is_set(state.get("finished")),
        ..Arrived::default()
    })
}

fn rows(listed: &Value) -> Option<Vec<Value>> {
    Some(listed.as_list()?.iter().collect())
}

fn texts(row: &Value) -> Option<Vec<String>> {
    rows(row)?.iter().map(|part| part.as_text().map(String::from)).collect()
}

fn three(row: &Value) -> Option<(String, String, String)> {
    let [first, second, third]: [String; 3] = texts(row)?.try_into().ok()?;
    Some((first, second, third))
}

/// Read a (name, text, text) row, the name as its exact bytes.
fn named_three(row: &Value) -> Option<(Vec<u8>, String, String)> {
    let [name, second, third]: [Value; 3] = rows(row)?.try_into().ok()?;
    Some((name_bytes(&name)?, second.as_text()?.to_string(), third.as_text()?.to_string()))
}

fn two(row: &Value) -> Option<(String, String)> {
    let [first, second]: [String; 2] = texts(row)?.try_into().ok()?;
    Some((first, second))
}

fn index_change(row: &Value) -> Option<(Vec<u8>, Vec<IndexEntry>, Vec<IndexEntry>)> {
    let [rel, before, after]: [Value; 3] = rows(row)?.try_into().ok()?;
    let entries = |listed: &Value| rows(listed)?.iter().map(|entry| three(entry).map(|(mode, oid, stage)| (mode.into_bytes(), oid.into_bytes(), stage.into_bytes()))).collect::<Option<Vec<_>>>();
    Some((name_bytes(&rel)?, entries(&before)?, entries(&after)?))
}

/// Read a mapping of names to text in its order, each name as its exact bytes.
fn texts_by_name(map: &Value) -> Option<Vec<(Vec<u8>, String)>> {
    map.as_map()?.iter().map(|(key, value)| Some((name_bytes(&key)?, value.as_text()?.to_string()))).collect()
}

/// Read the bytes hex digits name, None for text that is not whole hex pairs.
fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len()).step_by(2).map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok()).collect()
}
