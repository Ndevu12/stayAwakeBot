//! Write scan reports as saw-present writes them, one JSON request per line on standard input. A
//! request holds a `report` as main's `ScanReport` holds it, the signatures' `words`, the `surface`
//! (`terminal`) and, for the terminal, `color`, `collapse_clean_over` and `detail`. Each answer
//! line holds the `text`.

use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

use saw_model::scan_report::ScanReport;
use saw_model::signature_words::SignatureWords;
use saw_present::scan_output::terminal::{TerminalLayout, render_terminal};

fn answer(line: &str) -> Result<String, String> {
    let request: Value = serde_json::from_str(line).map_err(|error| error.to_string())?;
    let report: ScanReport = serde_json::from_value(request["report"].clone()).map_err(|error| error.to_string())?;
    let words: SignatureWords = serde_json::from_value(request["words"].clone()).map_err(|error| error.to_string())?;
    let text = match request["surface"].as_str() {
        Some("terminal") => {
            let layout = TerminalLayout {
                color: request["color"].as_bool().unwrap_or(false),
                collapse_clean_over: request["collapse_clean_over"].as_u64().unwrap_or(0) as usize,
                detail: request["detail"].as_bool().unwrap_or(true),
            };
            render_terminal(&report, &words, layout)
        }
        other => return Err(format!("no such surface: {other:?}")),
    };
    Ok(json!({ "text": text }).to_string())
}

fn main() -> Result<(), String> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|error| error.to_string())?;
        writeln!(out, "{}", answer(&line)?).map_err(|error| error.to_string())?;
    }
    Ok(())
}
