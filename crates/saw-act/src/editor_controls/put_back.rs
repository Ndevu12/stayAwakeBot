//! Puts back each editor setting the record says saw changed, and keeps what it could not.

use std::path::Path;

use saw_model::editor_controls::EditorsTakenBack;
use saw_platform::files::path_of_text;
use saw_platform::sandbox::paths::tidy;
use saw_platform::sandbox::write::{replace, AtALink};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::jsonc::editing::{append_key, set_member, set_value};

use crate::change_record::{remembered, write_record};
use crate::config_file::{mode_kept, read_exactly};
use super::PassStopped;

const NOT_WRITABLE_TEXT: &str = "a key or literal that cannot be written as UTF-8";
const NOT_A_LITERAL: &str = "a recorded literal that is not text";

fn shown(value: &Value) -> String {
    value.display_text()
}

fn name_of(value: &Value) -> SurrogateText {
    value.to_surrogate_text().unwrap_or_else(|| SurrogateText::Text(value.display_text()))
}

/// Put back every change the record holds whose earlier literal is known.
pub fn take_back(record: &Path) -> Result<EditorsTakenBack, PassStopped> {
    let mut out = EditorsTakenBack::default();
    let Some(entries) = remembered(record)? else {
        out.unreadable_record = true;
        return Ok(out);
    };
    let mut left = Vec::new();
    for entry in entries {
        let (Some(path), Some(key)) = (entry.get("path").and_then(|path| path.to_surrogate_text()), entry.get("key").and_then(|key| key.to_surrogate_text())) else {
            continue;
        };
        let label = SurrogateText::from_code_points([path.code_points(), ": ".chars().map(u32::from).collect(), key.code_points()].concat());
        let at: Vec<SurrogateText> = match entry.get("at").as_ref().and_then(Value::as_list) {
            Some(names) if !names.is_empty() => names.iter().map(|name| name_of(&name)).collect(),
            _ => vec![key.clone()],
        };
        let was = entry.get("was").unwrap_or(Value::Null);
        if was == Value::Null {
            out.kept.push(label);
            left.push(entry);
            continue;
        }
        let file = path_of_text(&path).map(tidy);
        let Some(text) = file.as_deref().and_then(read_exactly) else {
            out.failed.push(label);
            left.push(entry);
            continue;
        };
        let file = file.unwrap_or_default();
        let written = match put_back(&text, &at, &was)? {
            Some(result) => replace(&file, result.as_bytes(), mode_kept(&file), AtALink::Refuse).is_ok(),
            None => false,
        };
        if written {
            out.restored.push(label);
        } else {
            out.failed.push(label);
            left.push(entry);
        }
    }
    if !write_record(record, left) {
        out.record_not_updated = true;
    }
    Ok(out)
}

/// Set the value the names lead to back to the recorded literal, the way it was written.
fn put_back(text: &str, at: &[SurrogateText], was: &Value) -> Result<Option<String>, PassStopped> {
    let aimed = match at.len() {
        1 | 2 => at,
        3 => &at[1..],
        _ => return Ok(None),
    };
    let names: Option<Vec<&str>> = aimed.iter().map(SurrogateText::as_str).collect();
    match (names.as_deref(), was.as_text()) {
        (Some([key]), Some(literal)) => Ok(set_value(text, key, literal)?.map(|(edited, _)| edited)),
        (Some([key, member]), Some(literal)) => Ok(set_member(text, key, member, literal)?.map(|(edited, _)| edited)),
        (None, _) if aimed.len() == 1 => match append_key(text, "", "") {
            Some(_) => Err(PassStopped(NOT_WRITABLE_TEXT.into())),
            None => Ok(None),
        },
        (Some([key]), None) => match set_value(text, key, "")? {
            Some((_, edit)) if edit.was.is_some() || was.to_surrogate_text().is_some() => Err(PassStopped(NOT_A_LITERAL.into())),
            Some(_) => Ok(append_key(text, key, &shown(was)).map(|(edited, _)| edited)),
            None => Ok(None),
        },
        (Some([key, member]), None) => match set_member(text, key, member, "")? {
            Some(_) => Err(PassStopped(NOT_A_LITERAL.into())),
            None => Ok(None),
        },
        _ => Ok(None),
    }
}
