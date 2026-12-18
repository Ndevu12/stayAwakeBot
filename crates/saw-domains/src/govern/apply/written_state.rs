//! Reads the replayed result a recorded check holds into what the writer writes.

use std::collections::BTreeMap;
use std::path::PathBuf;

use saw_git::governed::apply::Written;
use saw_git::governed::listings::IndexEntry;
use saw_utils::data_value::Value;

/// Read the replayed result of a recorded check, None when a field is missing or not as written.
pub(super) fn written_of(state: &Value) -> Option<Written> {
    let text = |key: &str| state.get(key)?.as_text().map(String::from);
    let path = |key: &str| text(key).map(PathBuf::from);
    let stash_log = match state.get("stash_log") {
        Some(Value::Text(hex)) if !hex.is_empty() => Some(from_hex(&hex)?),
        _ => None,
    };
    let fetch_head = match state.get("fetch_head") {
        None | Some(Value::Null) => None,
        Some(found) => Some(from_hex(found.as_text()?)?),
    };
    Some(Written {
        top: path("top")?,
        git_dir: path("git_dir")?,
        holding: path("holding")?,
        files_after: text("files_after")?,
        files: rows(&state.get("files")?)?.into_iter().map(|row| three(&row)).collect::<Option<_>>()?,
        before: texts_by_text(&state.get("before")?)?,
        digests: texts_by_text(&state.get("written")?)?,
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

fn two(row: &Value) -> Option<(String, String)> {
    let [first, second]: [String; 2] = texts(row)?.try_into().ok()?;
    Some((first, second))
}

fn index_change(row: &Value) -> Option<(String, Vec<IndexEntry>, Vec<IndexEntry>)> {
    let [rel, before, after]: [Value; 3] = rows(row)?.try_into().ok()?;
    let entries = |listed: &Value| rows(listed)?.iter().map(|entry| three(entry).map(|(mode, oid, stage)| (mode.into_bytes(), oid.into_bytes(), stage.into_bytes()))).collect::<Option<Vec<_>>>();
    Some((rel.as_text()?.to_string(), entries(&before)?, entries(&after)?))
}

fn texts_by_text(map: &Value) -> Option<BTreeMap<String, String>> {
    map.as_map()?.iter().map(|(key, value)| Some((key.as_text()?.to_string(), value.as_text()?.to_string()))).collect()
}

/// Read the bytes hex digits name, None for text that is not whole hex pairs.
fn from_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len()).step_by(2).map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok()).collect()
}
