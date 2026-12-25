//! Answer questions about scan reports, one JSON request per line on standard input. A request
//! holds a `report` as main's `ScanReport` holds it and `keep_first_error`, a list of
//! `[result index, reason or null]` to record in order. Each answer line holds the `document`,
//! written as `json.dumps(report.to_payload(), indent=2)` writes it, and each result's `error` and
//! `error_besides_unchecked_merges`.

use std::io::{self, BufRead, Write};

use serde::Deserialize;
use serde_json::json;

use saw_model::scan_report::ScanReport;
use saw_utils::json::writing::{Style, to_string};

#[derive(Deserialize)]
struct Request {
    report: ScanReport,
    #[serde(default)]
    keep_first_error: Vec<(usize, Option<String>)>,
}

fn answer(line: &str) -> Result<String, String> {
    let mut request: Request = serde_json::from_str(line).map_err(|error| error.to_string())?;
    for (index, reason) in &request.keep_first_error {
        let result = request.report.results.get_mut(*index).ok_or("no such result")?;
        result.keep_first_error(reason.as_deref());
    }
    let report = &request.report;
    let document = to_string(&report.to_document(), Style::INDENTED).map_err(|error| error.to_string())?;
    let errors: Vec<_> = report.results.iter().map(|result| &result.error).collect();
    let besides: Vec<_> = report.results.iter().map(|result| result.error_besides_unchecked_merges()).collect();
    Ok(json!({"document": document, "error": errors, "error_besides_unchecked_merges": besides}).to_string())
}

fn main() -> Result<(), String> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|error| error.to_string())?;
        writeln!(out, "{}", answer(&line)?).map_err(|error| error.to_string())?;
    }
    Ok(())
}
