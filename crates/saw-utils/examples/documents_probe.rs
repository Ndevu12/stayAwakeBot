//! Answers requests read one per line in JSON: reads the YAML, JSON or TOML document a request carries
//! in hex and writes the value in typed-tree form, or the error main's reader would raise.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use serde_json::{Value as Json, json};

use saw_utils::data_value::Value;
use saw_utils::yaml::{load, load_all};
use saw_utils::json::reading::{loads, loads_bytes};
use saw_utils::toml::{self, TomlError};

/// Write a value in typed-tree form, a shared collection numbered when first written and named
/// by its number after.
fn typed(value: &Value, numbers: &mut HashMap<(usize, usize), usize>) -> Json {
    let mut numbered = |kind: &str, address: (usize, usize), write: &mut dyn FnMut(&mut HashMap<(usize, usize), usize>) -> Json| {
        if let Some(number) = numbers.get(&address) {
            return json!(["ref", number]);
        }
        let number = numbers.len();
        numbers.insert(address, number);
        json!([kind, number, write(numbers)])
    };
    match value {
        Value::Null => json!(["none"]),
        Value::Bool(value) => json!(["bool", value]),
        Value::Integer(value) => json!(["int", value.to_string()]),
        Value::UnboundedInteger(value) => json!(["int", value.decimal_text()]),
        Value::Float(value) if value.is_nan() => json!(["float", "nan"]),
        Value::Float(value) => json!(["float", format!("{:016x}", value.to_bits())]),
        Value::Text(text) => json!(["str", text]),
        Value::TextWithSurrogates(points) => json!(["surrogates", points.to_vec()]),
        Value::Bytes(bytes) => json!(["bytes", bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>()]),
        Value::Date(_) | Value::DateTime(_) | Value::Time(_) => json!(["time", value.repr_text()]),
        Value::Pair(pair) => json!(["tuple", [typed(&pair.0, numbers), typed(&pair.1, numbers)]]),
        Value::Uid(number) => json!(["uid", number.to_string()]),
        Value::List(items) => numbered("list", items.identity(), &mut |numbers| items.iter().map(|item| typed(&item, numbers)).collect()),
        Value::Set(items) => numbered("set", items.identity(), &mut |numbers| {
            let mut written: Vec<Json> = items.iter().map(|item| typed(&item, numbers)).collect();
            written.sort_by_key(Json::to_string);
            Json::Array(written)
        }),
        Value::Map(entries) => numbered("map", entries.identity(), &mut |numbers| {
            entries.iter().map(|(key, value)| json!([typed(&key, numbers), typed(&value, numbers)])).collect()
        }),
    }
}

/// Answer one request. Takes it. Returns the typed tree or the error.
fn answer(request: &Json) -> Json {
    let hex = request["utf8_hex"].as_str().unwrap_or_default();
    let bytes: Vec<u8> = (0..hex.len() / 2).filter_map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).ok()).collect();
    let mut numbers = HashMap::new();
    if request["format"] == "json_bytes" {
        return match loads_bytes(&bytes) {
            Ok(value) => json!({"value": typed(&value, &mut numbers)}),
            Err(error) => json!({"error": [format!("{:?}", error.exception()), error.to_string()]}),
        };
    }
    let Ok(text) = String::from_utf8(bytes) else { return json!({"error": ["probe", "not UTF-8"]}) };
    if request["format"] == "json" {
        return match loads(&text) {
            Ok(_) if request["outcome_only"] == true => json!({"value": "read"}),
            Ok(value) => json!({"value": typed(&value, &mut numbers)}),
            Err(error) => json!({"error": [format!("{:?}", error.exception()), error.to_string()]}),
        };
    }
    if request["format"] == "toml" {
        return match toml::loads(&text) {
            Ok(value) => json!({"value": typed(&value, &mut numbers)}),
            Err(TomlError::Decode(message)) => json!({"error": ["TOMLDecodeError", message]}),
            Err(TomlError::Raised { exception, text }) => json!({"error": [format!("{exception:?}"), text]}),
        };
    }
    let loaded = if request["all"].as_bool() == Some(true) {
        load_all(&text).map(|documents| Json::Array(documents.iter().map(|document| typed(document, &mut numbers)).collect()))
    } else {
        load(&text).map(|document| typed(&document, &mut numbers))
    };
    match loaded {
        Ok(tree) => json!({"value": tree}),
        Err(error) => json!({"error": [format!("{:?}", error.exception()), error.to_string()]}),
    }
}

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let _ = writeln!(out, "{}", answer(&request));
    }
}
