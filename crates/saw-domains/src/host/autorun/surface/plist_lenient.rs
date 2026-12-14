//! Reads the top-level launch keys out of plist text the strict reader refused, tag by tag, and
//! tells whether the command keys were read without loss.

use std::collections::BTreeMap;

use saw_utils::characters::is_space;

use super::plist_strict::PlistValue;

/// The keys a launch agent re-runs and starts by.
pub const LAUNCH_KEYS: [&str; 8] =
    ["ProgramArguments", "Program", "RunAtLoad", "KeepAlive", "StartInterval", "StartCalendarInterval", "WatchPaths", "QueueDirectories"];
const LEAF_TAGS: [&str; 8] = ["key", "string", "integer", "real", "true", "false", "date", "data"];

/// The launch keys read, a key read as nothing kept as None.
pub type LaunchKeys = BTreeMap<String, Option<PlistValue>>;

#[derive(Default)]
struct Reader {
    found: LaunchKeys,
    complete: bool,
    depth: usize,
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

fn leaf_value(tag: &str, value: &str) -> Result<Option<PlistValue>, ()> {
    Ok(match tag {
        "true" => Some(PlistValue::Bool(true)),
        "false" => Some(PlistValue::Bool(false)),
        "integer" => {
            let digits = value.trim_matches(is_space).trim_start_matches('-');
            if digits.is_empty() || !digits.chars().all(|ch| ch.is_ascii_digit()) {
                None
            } else {
                Some(PlistValue::Integer(value.trim_matches(is_space).parse().map_err(|_| ())?))
            }
        }
        "real" => value.trim_matches(is_space).parse().ok().map(PlistValue::Real),
        "data" => Some(PlistValue::Bool(!value.trim_matches(is_space).is_empty())),
        "string" => Some(PlistValue::Text(value.to_string())),
        _ => Some(PlistValue::Bool(true)),
    })
}

impl Reader {
    fn start(&mut self, tag: &str) {
        if self.done {
            return;
        }
        if let Some(container) = &self.container {
            self.found.insert(container.clone(), Some(PlistValue::Bool(true)));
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
                self.found.insert(key.clone(), Some(PlistValue::Bool(false)));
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

    fn end(&mut self, tag: &str) -> Result<(), ()> {
        if self.done {
            return Ok(());
        }
        if self.open.as_deref().is_some_and(|open| open != tag) {
            self.complete = false;
        } else if tag == "dict" || tag == "array" {
            self.depth = self.depth.wrapping_sub(1);
            if self.depth == 1 {
                self.container = None;
            }
            if tag == "dict" && self.depth == 0 {
                self.done = true;
            }
            if tag == "array" && self.depth == 1 && let Some(items) = self.items.take() {
                self.found.insert("ProgramArguments".to_string(), Some(PlistValue::Array(items.into_iter().map(PlistValue::Text).collect())));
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

    fn data(&mut self, text: &str) {
        if self.open.is_some() && !self.done {
            self.text.push_str(text);
        }
    }

    fn not_text(&mut self) {
        if self.open.is_some() && !self.done {
            self.complete = false;
        }
    }

    fn readable(&self) -> bool {
        let arguments = matches!(self.found.get("ProgramArguments"), Some(Some(PlistValue::Array(_))));
        let program = matches!(self.found.get("Program"), Some(Some(PlistValue::Text(_))));
        self.complete && self.open.is_none() && self.items.is_none() && (arguments || program)
    }
}

/// Read the launch keys out of plist text tag by tag. Takes the text. Returns the keys when the
/// command keys were read without loss, else None.
pub fn lenient_launch_keys(text: &str) -> Option<LaunchKeys> {
    let mut reader = Reader { complete: true, ..Reader::default() };
    let mut rest = text;
    while !rest.is_empty() {
        let Some(at) = rest.find('<') else {
            reader.data(&unescaped(rest));
            break;
        };
        reader.data(&unescaped(&rest[..at]));
        rest = &rest[at..];
        if let Some(after) = rest.strip_prefix("<![CDATA[") {
            let end = after.find("]]>").unwrap_or(after.len());
            reader.data(&after[..end]);
            rest = after.get(end + 3..).unwrap_or("");
        } else if let Some(after) = rest.strip_prefix("<!--") {
            reader.not_text();
            rest = after.find("-->").map_or("", |end| &after[end + 3..]);
        } else if rest.starts_with("<!") || rest.starts_with("<?") {
            reader.not_text();
            rest = rest.find('>').map_or("", |end| &rest[end + 1..]);
        } else if let Some(after) = rest.strip_prefix("</") {
            let end = after.find('>').unwrap_or(after.len());
            reader.end(&tag_name(&after[..end])).ok()?;
            rest = after.get(end + 1..).unwrap_or("");
        } else if rest[1..].starts_with(|ch: char| ch.is_ascii_alphabetic()) {
            let end = rest.find('>').unwrap_or(rest.len());
            let inside = &rest[1..end];
            let name = tag_name(inside);
            reader.start(&name);
            if inside.ends_with('/') {
                reader.end(&name).ok()?;
            }
            rest = rest.get(end + 1..).unwrap_or("");
        } else {
            reader.data("<");
            rest = &rest[1..];
        }
    }
    reader.readable().then_some(reader.found)
}

fn tag_name(inside: &str) -> String {
    inside.split(|ch: char| is_space(ch) || ch == '/').next().unwrap_or("").to_lowercase()
}

/// Turn the character references XML defines into their characters. Takes the text. Returns it.
fn unescaped(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = rest.find(';').filter(|end| *end <= 12);
        let named = end.and_then(|end| match &rest[1..end] {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            reference => reference.strip_prefix('#').and_then(|number| match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => number.parse().ok(),
            }).and_then(char::from_u32),
        });
        match (named, end) {
            (Some(ch), Some(end)) => {
                out.push(ch);
                rest = &rest[end + 1..];
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}
