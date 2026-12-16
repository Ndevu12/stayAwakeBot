//! Write a git hook's lines for each JSON request on standard input: `lines`, `shown`, `quoted_root`,
//! `color`, and a `result` with `words` for `told`. Each answer holds the `text` and what it came to.

use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

use saw_model::scan_report::ScanResult;
use saw_model::signature_words::SignatureWords;
use saw_present::hook_messages::{HookReport, Told};

fn answer(line: &str) -> Result<Value, String> {
    let request: Value = serde_json::from_str(line).map_err(|error| error.to_string())?;
    let report = HookReport {
        shown: request["shown"].as_str().unwrap_or_default(),
        quoted_root: request["quoted_root"].as_str().unwrap_or_default(),
        colour: request["color"].as_bool().unwrap_or(false),
    };
    let text = match request["lines"].as_str() {
        Some("scanning") => report.scanning(),
        Some("scanned_clean") => report.scanned_clean(),
        Some("not_fully_scanned") => report.not_fully_scanned(),
        Some("did_not_finish") => report.did_not_finish(),
        Some("told") => {
            let result: ScanResult = serde_json::from_value(request["result"].clone()).map_err(|error| error.to_string())?;
            let words: SignatureWords = serde_json::from_value(request["words"].clone()).map_err(|error| error.to_string())?;
            let told = report.told(&result, &result.findings, &words);
            let came_to = told.as_ref().map(|(told, _)| match told {
                Told::Infected => "infected",
                Told::NotVerified => "not verified",
                Told::ToReview => "to review",
            });
            return Ok(json!({"text": told.map(|(_, text)| text).unwrap_or_default(), "told": came_to}));
        }
        other => return Err(format!("no lines named {other:?}")),
    };
    Ok(json!({"text": text, "told": null}))
}

fn main() -> Result<(), String> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|error| error.to_string())?;
        let answered = answer(&line)?;
        writeln!(out, "{answered}").map_err(|error| error.to_string())?;
    }
    Ok(())
}
