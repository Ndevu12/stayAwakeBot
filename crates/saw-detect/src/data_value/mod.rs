//! A value read from a YAML or JSON document, with mappings kept in the order they were written.
mod serialization;

/// A value read from a document.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Integer(i64),
    Float(f64),
    Text(String),
    List(Vec<Value>),
    Map(Vec<(String, Value)>),
}

impl Value {
    /// Return the text a value holds. Returns it, or None when the value is not text.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    /// Return the entries of a mapping. Returns them, or None when the value is not a mapping.
    pub fn as_map(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Map(entries) => Some(entries),
            _ => None,
        }
    }

    /// Return the items of a list. Returns them, or None when the value is not a list.
    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(items) => Some(items),
            _ => None,
        }
    }

    /// Return the value a mapping holds under a key. Takes the key. Returns the value, or None when
    /// the value is not a mapping or holds no such key.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_map()?.iter().find(|(name, _)| name == key).map(|(_, value)| value)
    }

    /// Tell whether a value counts as true in a condition: not null, false, zero or empty. Returns
    /// the answer.
    pub fn is_truthy(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Bool(value) => *value,
            Value::Integer(value) => *value != 0,
            Value::Float(value) => *value != 0.0,
            Value::Text(text) => !text.is_empty(),
            Value::List(items) => !items.is_empty(),
            Value::Map(entries) => !entries.is_empty(),
        }
    }

    /// Write a value as Python's `str` writes it. Returns the text.
    pub fn python_str(&self) -> String {
        match self {
            Value::Text(text) => text.clone(),
            other => other.python_repr(),
        }
    }

    /// Write a value as Python's `repr` writes it. Returns the text.
    pub fn python_repr(&self) -> String {
        match self {
            Value::Null => "None".to_string(),
            Value::Bool(true) => "True".to_string(),
            Value::Bool(false) => "False".to_string(),
            Value::Integer(value) => value.to_string(),
            Value::Float(value) => python_float(*value),
            Value::Text(text) => python_text_repr(text),
            Value::List(items) => format!("[{}]", items.iter().map(Value::python_repr).collect::<Vec<_>>().join(", ")),
            Value::Map(entries) => format!(
                "{{{}}}",
                entries.iter().map(|(key, value)| format!("{}: {}", python_text_repr(key), value.python_repr())).collect::<Vec<_>>().join(", ")
            ),
        }
    }
}

/// Write a float as Python's `repr` writes it. Takes the float. Returns the text.
fn python_float(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 { "inf" } else { "-inf" }.to_string();
    }
    let written = format!("{value:?}");
    if written.contains('e') && !written.contains("e-") {
        return written.replacen('e', "e+", 1);
    }
    written
}

/// Write text as Python's `repr` writes a string. Takes the text. Returns the quoted text.
pub fn python_text_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    let mut written = String::from(quote);
    for ch in text.chars() {
        match ch {
            '\\' => written.push_str("\\\\"),
            '\n' => written.push_str("\\n"),
            '\r' => written.push_str("\\r"),
            '\t' => written.push_str("\\t"),
            ch if ch == quote => {
                written.push('\\');
                written.push(ch);
            }
            ch if (ch as u32) < 0x20 || ch as u32 == 0x7f => written.push_str(&format!("\\x{:02x}", ch as u32)),
            ch => written.push(ch),
        }
    }
    written.push(quote);
    written
}
