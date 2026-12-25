//! Changes one standing rule or one setting in an agent's configuration text, leaving every other byte.

use saw_utils::data_value::Value;
use saw_utils::json::value_writing::dumps;
use saw_utils::patterns::{escape, Pattern, PatternError};

/// Write a value in JSON, none for a value JSON cannot hold.
pub fn literal(value: &Value) -> Option<String> {
    dumps(value)
}

fn quoted(word: &str) -> String {
    dumps(&Value::Text(word.into())).unwrap_or_default()
}

fn setting(key: &str, value_group: bool) -> Result<Pattern, PatternError> {
    let value = if value_group { r#""([^"]*)""# } else { r#""[^"]*""# };
    Pattern::new(&format!(r#"("?{}"?\s*[:=]\s*){value}"#, escape(key)))
}

/// Take a standing rule out of its list where it is written exactly once.
pub fn without(text: &str, rule: &str) -> Result<Option<String>, PatternError> {
    let rule = escape(&quoted(rule));
    for shape in [format!(r",\s*{rule}"), format!(r"{rule}\s*,\s*"), format!(r"\s*{rule}")] {
        if let [only] = Pattern::new(&shape)?.find_all(text)?.as_slice() {
            return Ok(Some(format!("{}{}", &text[..only.start()], &text[only.end()..])));
        }
    }
    Ok(None)
}

/// Set a quoted setting written exactly once, in JSON or TOML, to a JSON literal.
pub fn set_scalar(text: &str, key: &str, literal: &str) -> Result<Option<String>, PatternError> {
    let pattern = setting(key, false)?;
    let found = pattern.find_all(text)?;
    let [only] = found.as_slice() else { return Ok(None) };
    let lead = only.group(1).unwrap_or_default();
    Ok(Some(format!("{}{lead}{literal}{}", &text[..only.start()], &text[only.end()..])))
}

/// Read the quoted value the first setting of a key holds.
pub fn was_scalar(text: &str, key: &str) -> Result<Option<String>, PatternError> {
    Ok(setting(key, true)?.search(text)?.and_then(|found| found.group(2).map(String::from)))
}

/// Add each rule back at the head of the first allow list the text holds.
pub fn put_rules_back(text: &str, rules: &[Value]) -> Result<Option<String>, PatternError> {
    let allow = Pattern::new(r#"("allow"\s*:\s*\[)"#)?;
    let mut text = text.to_string();
    for rule in rules {
        let Some(at) = allow.search(&text)?.map(|found| found.end()) else { return Ok(None) };
        text = format!("{}\n    {},{}", &text[..at], literal(rule).unwrap_or_default(), &text[at..]);
    }
    Ok(Some(text))
}
