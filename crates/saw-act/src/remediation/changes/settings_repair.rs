//! Removes the injected automatic-task settings from an editor settings file, every other setting
//! and byte kept.

use saw_detect::matchers::structural::lets_tasks_run;
use saw_utils::data_value::Value;
use saw_utils::json::writing::{Style, to_string};
use saw_utils::jsonc::load_jsonc;
use saw_utils::jsonc::removing::{remove_key, remove_member};

use super::ChangeError;

const ALLOW_AUTOMATIC_TASKS: &str = "task.allowAutomaticTasks";
const TASK_LIST: &str = "tasks";
const PANEL_HIDING_SETTINGS: [&str; 2] = ["terminal.integrated.hideOnStartup", "debug.openDebug"];
const INDENTED_KEEPING_NON_ASCII: Style = Style { indent: Some(2), compact_separators: false, ensure_ascii: false };

fn is_injected(key: &Value) -> bool {
    key.as_text().is_some_and(|key| key == ALLOW_AUTOMATIC_TASKS || key == TASK_LIST || PANEL_HIDING_SETTINGS.contains(&key))
}

/// The settings text without the injected settings, unchanged when it holds no tasks and lets none run.
pub fn strip_settings_autorun(text: &str) -> Result<String, ChangeError> {
    if load_jsonc(text)?.is_some_and(|settings| settings.as_map().is_some() && settings.get(TASK_LIST).is_none() && !lets_tasks_run(&settings)) {
        return Ok(text.into());
    }
    let mut edited = text.to_string();
    if let Some((done, _)) = remove_key(&edited, ALLOW_AUTOMATIC_TASKS)? {
        edited = done;
    }
    if let Some((done, _)) = remove_member(&edited, TASK_LIST)? {
        edited = done;
    }
    if edited == text {
        return rewritten_without_autorun(text);
    }
    for key in PANEL_HIDING_SETTINGS {
        if let Some((done, _)) = remove_key(&edited, key)? {
            edited = done;
        }
    }
    if keeps_the_rest(text, &edited)? {
        return Ok(edited);
    }
    rewritten_without_autorun(text)
}

/// The settings written back whole without the injected settings, unchanged when they cannot be.
fn rewritten_without_autorun(text: &str) -> Result<String, ChangeError> {
    let Some(Value::Map(entries)) = load_jsonc(text)? else { return Ok(text.into()) };
    let holds_autorun = entries.iter().any(|(key, _)| key.as_text().is_some_and(|key| key == ALLOW_AUTOMATIC_TASKS || key == TASK_LIST));
    if !holds_autorun {
        return Ok(text.into());
    }
    let kept = Value::map(entries.iter().filter(|(key, _)| !is_injected(key)).collect());
    if holds_a_number_json_cannot_write(&kept) {
        return Ok(text.into());
    }
    Ok(to_string(&kept, INDENTED_KEEPING_NON_ASCII).map(|written| written + "\n").unwrap_or_else(|_| text.into()))
}

/// Tell whether a value holds NaN or an infinity, which strict JSON has no way to write.
fn holds_a_number_json_cannot_write(value: &Value) -> bool {
    let mut pending = vec![value.clone()];
    while let Some(item) = pending.pop() {
        match item {
            Value::Float(number) if !number.is_finite() => return true,
            Value::List(items) => pending.extend(items.iter()),
            Value::Map(entries) => pending.extend(entries.iter().map(|(_, value)| value)),
            _ => {}
        }
    }
    false
}

/// Tell whether edited settings still parse with every setting but the injected ones unchanged.
pub fn keeps_the_rest(before: &str, after: &str) -> Result<bool, ChangeError> {
    if after == before {
        return Ok(true);
    }
    let (Some(Value::Map(old)), Some(new @ Value::Map(_))) = (load_jsonc(before)?, load_jsonc(after)?) else { return Ok(false) };
    Ok(Value::map(old.iter().filter(|(key, _)| !is_injected(key)).collect()).same_value(&new))
}
