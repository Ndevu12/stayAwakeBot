//! Answer, for each JSON request on standard input, either the hook scripts saw writes for an event
//! or what saw tells of a script. Used to compare with `main`.

use std::io::{self, BufRead, Write};

use saw_git::hook_scripts::{claims_to_be_saws, is_exactly_saws, render, render_earlier};
use serde_json::{Value, json};

fn answer(request: &Value) -> Value {
    if let Some(script) = request["script"].as_str() {
        return match (claims_to_be_saws(script), is_exactly_saws(script)) {
            (Ok(claims), Ok(exact)) => json!({"claims": claims, "exact": exact}),
            (Err(error), _) | (_, Err(error)) => json!({"error": error.to_string()}),
        };
    }
    let text = |key: &str| request[key].as_str().unwrap_or_default().to_string();
    let (event, saw, config) = (text("event"), text("saw"), request["config"].as_str());
    json!({"current": render(&event, &saw, config), "earlier": render_earlier(&event, &saw, config)})
}

fn main() -> Result<(), String> {
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        writeln!(out, "{}", answer(&request)).map_err(|e| e.to_string())?;
    }
    Ok(())
}
