//! Reads the top-level launch keys out of plist text the strict reader refused, tag by tag, and
//! tells whether the command keys were read without loss.

use std::collections::BTreeMap;

use saw_utils::characters::{is_digit, is_space};

use saw_utils::data_value::Value;
use saw_utils::numbers::{float_from_text, int_from_text};

use super::html_tokens::{tokenize, HandlerStopped, TokenHandler};

/// The keys a launch agent re-runs and starts by.
pub const LAUNCH_KEYS: [&str; 8] =
    ["ProgramArguments", "Program", "RunAtLoad", "KeepAlive", "StartInterval", "StartCalendarInterval", "WatchPaths", "QueueDirectories"];
const LEAF_TAGS: [&str; 8] = ["key", "string", "integer", "real", "true", "false", "date", "data"];

/// The launch keys read, a key read as nothing kept as None.
pub type LaunchKeys = BTreeMap<String, Option<Value>>;

#[derive(Default)]
struct Reader {
    found: LaunchKeys,
    complete: bool,
    depth: i64,
    done: bool,
    key: Option<String>,
    open: Option<String>,
    text: String,
    items: Option<Vec<String>>,
    container: Option<String>,
}

fn is_launch_key(key: &Option<String>) -> bool {
    key.as_deref().is_some_and(|key| LAUNCH_KEYS.contains(&key))
}

fn leaf_value(tag: &str, value: &str) -> Result<Option<Value>, HandlerStopped> {
    Ok(match tag {
        "true" => Some(Value::Bool(true)),
        "false" => Some(Value::Bool(false)),
        "integer" => {
            let digits = value.trim_matches(is_space).trim_start_matches('-');
            if digits.is_empty() || !digits.chars().all(is_digit) {
                None
            } else {
                Some(Value::integer(int_from_text(value, 10).map_err(|_| HandlerStopped)?))
            }
        }
        "real" => float_from_text(value).ok().map(Value::Float),
        "data" => Some(Value::Bool(!value.trim_matches(is_space).is_empty())),
        "string" => Some(Value::Text(value.to_string())),
        _ => Some(Value::Bool(true)),
    })
}

impl Reader {
    fn start(&mut self, tag: &str) {
        if self.done {
            return;
        }
        if let Some(container) = &self.container {
            self.found.insert(container.clone(), Some(Value::Bool(true)));
        }
        if self.open.is_some() {
            self.complete = false;
        } else if tag == "dict" || tag == "array" {
            if self.items.is_some() {
                self.complete = false;
            } else if self.depth == 1 && self.key.as_deref() == Some("ProgramArguments") && tag == "array" {
                self.items = Some(Vec::new());
            } else if self.depth == 1 && is_launch_key(&self.key) {
                let key = self.key.take().unwrap_or_default();
                self.found.insert(key.clone(), Some(Value::Bool(false)));
                self.container = Some(key);
            }
            self.depth += 1;
        } else if LEAF_TAGS.contains(&tag) {
            self.open = Some(tag.to_string());
            self.text.clear();
        } else if self.items.is_some() {
            self.complete = false;
        }
    }

    fn end(&mut self, tag: &str) -> Result<(), HandlerStopped> {
        if self.done {
            return Ok(());
        }
        if self.open.as_deref().is_some_and(|open| open != tag) {
            self.complete = false;
        } else if tag == "dict" || tag == "array" {
            self.depth -= 1;
            if self.depth == 1 {
                self.container = None;
            }
            if tag == "dict" && self.depth == 0 {
                self.done = true;
            }
            if tag == "array" && self.depth == 1 && let Some(items) = self.items.take() {
                self.found.insert("ProgramArguments".to_string(), Some(Value::list(items.into_iter().map(Value::Text).collect())));
                self.key = None;
            }
        } else if self.open.as_deref() == Some(tag) {
            let value = std::mem::take(&mut self.text);
            self.open = None;
            if let Some(items) = &mut self.items {
                if tag == "string" && self.depth == 2 { items.push(value) } else { self.complete = false }
            } else if tag == "key" {
                if self.depth == 1 {
                    self.key = Some(value);
                }
            } else if self.depth == 1 && is_launch_key(&self.key) {
                let key = self.key.take().unwrap_or_default();
                self.found.insert(key, leaf_value(tag, &value)?);
            }
        }
        Ok(())
    }

    fn readable(&self) -> bool {
        let arguments = matches!(self.found.get("ProgramArguments"), Some(Some(Value::List(_))));
        let program = matches!(self.found.get("Program"), Some(Some(Value::Text(_))));
        self.complete && self.open.is_none() && self.items.is_none() && (arguments || program)
    }
}

impl TokenHandler for Reader {
    fn start_tag(&mut self, tag: &str) -> Result<(), HandlerStopped> {
        self.start(tag);
        Ok(())
    }

    fn end_tag(&mut self, tag: &str) -> Result<(), HandlerStopped> {
        self.end(tag)
    }

    fn data(&mut self, text: &str) {
        if self.open.is_some() && !self.done {
            self.text.push_str(text);
        }
    }

    fn comment(&mut self, text: &str) {
        if self.open.is_none() || self.done {
            return;
        }
        match text.strip_prefix("[CDATA[").and_then(|inside| inside.strip_suffix("]]")) {
            Some(inside) => self.text.push_str(inside),
            None => self.complete = false,
        }
    }

    fn unknown_declaration(&mut self, text: &str) {
        if self.done || self.open.is_none() {
            return;
        }
        match text.strip_prefix("CDATA[") {
            Some(inside) => self.text.push_str(inside),
            None => self.complete = false,
        }
    }

    fn declaration(&mut self, _text: &str) {
        if self.open.is_some() && !self.done {
            self.complete = false;
        }
    }

    fn processing_instruction(&mut self, text: &str) {
        self.declaration(text);
    }
}

/// Read the launch keys out of plist text tag by tag, the way main's `HTMLParser` reader does.
/// Takes the text. Returns the keys when the command keys were read without loss, else None.
pub fn lenient_launch_keys(text: &str) -> Option<LaunchKeys> {
    let mut reader = Reader { complete: true, ..Reader::default() };
    tokenize(text, &mut reader).ok()?;
    reader.readable().then_some(reader.found)
}
