//! Answers requests to saw-ui and saw-utils' `safe_text`, one JSON request per line on standard
//! input. A request names its `op` and that call's arguments; untrusted text for `safe_text` comes as
//! its code points, so lone surrogates reach it. Each answer line holds the call's `out`.

use std::io::{self, BufRead, Write};

use serde_json::{Map, Value, json};

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_ui::{icons, paint, palette};
use saw_utils::safe_text;

fn text(request: &Value, key: &str) -> String {
    request[key].as_str().unwrap_or_default().to_string()
}

fn number(request: &Value, key: &str) -> usize {
    request[key].as_u64().map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX))
}

fn points(request: &Value, key: &str) -> SurrogateText {
    let points = request[key].as_array().into_iter().flatten().filter_map(Value::as_u64).filter_map(|n| u32::try_from(n).ok());
    SurrogateText::from_code_points(points.collect())
}

fn tables() -> Value {
    let names = ["ok", "critical", "warning", "info", "unknown", "fail", "detail", "meta"];
    let markers: Map<String, Value> = names.iter().zip(icons::ALL).map(|(name, glyph)| ((*name).to_string(), json!(glyph))).collect();
    let asked = ["critical", "high", "medium", "low", "warning", "info", "unknown", "ok", "INFECTED", "SUSPECT", "ERROR", "RESIDUE", "clean", "nope", ""];
    let table = |colour: fn(&str) -> Option<&'static str>| -> Map<String, Value> {
        asked.iter().filter_map(|name| colour(name).map(|code| ((*name).to_string(), json!(code)))).collect()
    };
    json!({"marker": markers, "severity": table(palette::severity_colour), "status": table(palette::status_colour), "link": palette::LINK, "reset": paint::RESET})
}

fn answer(request: &Value) -> Result<Value, String> {
    let colour = request["code"].as_str();
    let on = request["color"].as_bool().unwrap_or(false);
    let limit = number(request, "limit");
    let width = number(request, "width");
    Ok(match request["op"].as_str().unwrap_or_default() {
        "tables" => tables(),
        "paint" => json!(paint::paint(&text(request, "text"), colour, on)),
        "rule" => json!(saw_ui::rule(width, request["char"].as_str().unwrap_or(saw_ui::LINE))),
        "wrap" => {
            let hanging = request["hanging"].as_u64().map(|n| usize::try_from(n).unwrap_or(usize::MAX));
            json!(saw_ui::wrap(&text(request, "text"), width, number(request, "indent"), hanging))
        }
        "block" => json!(saw_ui::block(&text(request, "text"), number(request, "indent"), width, &text(request, "marker"), colour, on)),
        "marked_list" => {
            let items: Vec<&str> = request["items"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            let start = request["start"].as_i64().unwrap_or(1);
            let ordered = request["ordered"].as_bool().unwrap_or(false);
            json!(saw_ui::marked_list(&items, ordered, number(request, "indent"), width, start, colour, on))
        }
        "sanitize" => json!(safe_text::sanitized(&points(request, "points"), limit)),
        "code" => json!(safe_text::code(&points(request, "points"), limit)),
        "quoted" => json!(safe_text::quoted(&points(request, "points"), limit)),
        "table_cell" => json!(safe_text::table_cell(&points(request, "points"), limit)),
        "plain" => json!(safe_text::plain(&points(request, "points"), limit)),
        "home_shown" => json!(safe_text::home_shown(&points(request, "points"), &points(request, "home"), limit)),
        other => return Err(format!("no such op: {other}")),
    })
}

fn main() -> Result<(), String> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|error| error.to_string())?;
        let request: Value = serde_json::from_str(&line).map_err(|error| error.to_string())?;
        writeln!(out, "{}", json!({"out": answer(&request)?})).map_err(|error| error.to_string())?;
    }
    Ok(())
}
