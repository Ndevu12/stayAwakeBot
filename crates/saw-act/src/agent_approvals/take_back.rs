//! Puts back each standing approval and setting the record says saw withdrew, and keeps what it could not.

use std::path::Path;
use std::rc::Rc;

use saw_model::agent_approvals::AgentsTakenBack;
use saw_platform::sandbox::write::{replace, AtALink};
use saw_utils::data_value::Value;

use super::edits::{literal, put_rules_back, set_scalar};
use super::PassStopped;
use crate::change_record::{remembered, write_record};
use crate::config_file::{mode_kept, read_exactly};

/// List the rules an entry names to put back, each one held as text.
fn rules_of(entry: &Value) -> Result<Vec<Value>, PassStopped> {
    let is_text = |item: &Value| item.to_surrogate_text().is_some();
    let Some(rules) = entry.get("rules") else { return Ok(Vec::new()) };
    if let Some(items) = rules.as_list() {
        return Ok(items.iter().filter(is_text).collect());
    }
    if let Some(entries) = rules.as_map() {
        return Ok(entries.iter().map(|(key, _)| key).filter(is_text).collect());
    }
    match rules {
        Value::Text(word) => Ok(word.chars().map(|point| Value::Text(point.into())).collect()),
        Value::TextWithSurrogates(points) => Ok(points.iter().map(|point| one_point(*point)).collect()),
        _ => Err(PassStopped("the record lists its rules in a form that cannot be read".into())),
    }
}

fn one_point(point: u32) -> Value {
    char::from_u32(point).map_or_else(|| Value::TextWithSurrogates(Rc::from([point].as_slice())), |single| Value::Text(single.into()))
}

/// Put back what one entry names, none when it cannot be.
fn restored(text: &str, rules: &[Value], keys: Option<&Value>) -> Result<Option<String>, PassStopped> {
    let mut stepped = if rules.is_empty() { Some(text.to_string()) } else { put_rules_back(text, rules)? };
    for (key, value) in keys.and_then(Value::as_map).into_iter().flat_map(|entries| entries.iter()) {
        let Some(held) = stepped.as_deref() else { continue };
        if matches!(value, Value::Null) {
            continue;
        }
        // A key holding a lone surrogate never matches UTF-8 text, so its entry stays in the record.
        stepped = match (key.as_text(), literal(&value)) {
            (Some(key), Some(written)) => set_scalar(held, key, &written)?,
            _ => None,
        };
    }
    Ok(stepped)
}

/// Put back every approval the record holds, keeping in it each one that could not be put back.
pub fn take_back(record: &Path) -> Result<AgentsTakenBack, PassStopped> {
    let mut out = AgentsTakenBack::default();
    let Some(entries) = remembered(record)? else {
        out.unreadable_record = true;
        return Ok(out);
    };
    let mut left = Vec::new();
    for entry in entries {
        let Some(named) = entry.get("path").filter(|path| path.to_surrogate_text().is_some()) else { continue };
        let path = named.as_text_replacing_surrogates().unwrap_or_default();
        let rules = rules_of(&entry)?;
        let keys = entry.get("keys").filter(|keys| keys.as_map().is_some());
        let file = Path::new(&path);
        let put_back = match named.as_text().and_then(|_| read_exactly(file)) {
            Some(text) => restored(&text, &rules, keys.as_ref())?
                .is_some_and(|result| replace(file, result.as_bytes(), mode_kept(file), AtALink::Refuse).is_ok()),
            None => false,
        };
        if put_back {
            out.restored.push(path);
        } else {
            out.failed.push(path);
            left.push(entry);
        }
    }
    if !write_record(record, left) {
        out.record_not_updated = true;
    }
    Ok(out)
}
