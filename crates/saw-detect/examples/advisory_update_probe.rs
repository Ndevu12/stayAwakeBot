//! Answers requests read one per line in JSON: updates the advisory database folder a request
//! names from the export archives it serves for each ecosystem, at the moment it gives, and
//! reports the progress lines, the manifest and the exception that stopped the update. It also words
//! the HTTPError of the status a request gives.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use serde_json::{Value as Json, json};

use saw_detect::dependencies::advisories::http_status_phrases::http_error;
use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::dependencies::advisories::{ExportSource, Raised, update};

/// Serves the archive a request names for each ecosystem, and refuses any other.
struct ServedArchives(BTreeMap<String, PathBuf>);

impl ExportSource for ServedArchives {
    fn save_export(&self, bucket: &str, archive_path: &Path) -> Result<(), Raised> {
        let served = self.0.get(bucket).ok_or_else(|| Raised::new("URLError", format!("no archive is served for {bucket}")))?;
        fs::copy(served, archive_path).map(|_| ()).map_err(|error| Raised::new("OSError", error.to_string()))
    }
}

fn answer(request: &Json) -> Json {
    let folder = PathBuf::from(request["folder"].as_str().unwrap_or_default());
    let archives = request["archives"].as_object().into_iter().flatten().map(|(bucket, path)| (bucket.clone(), PathBuf::from(path.as_str().unwrap_or_default())));
    let source = ServedArchives(archives.collect());
    let asked: Vec<String> = request["ecosystems"].as_array().into_iter().flatten().filter_map(|name| name.as_str().map(String::from)).collect();
    let now = Now {
        utc_microseconds: i128::from(request["now"][0].as_i64().unwrap_or_default()),
        local_offset_seconds: request["now"][1].as_i64().unwrap_or_default(),
    };
    let mut logged = Vec::new();
    match update(&asked, &folder, &source, &now, &mut |line| logged.push(line.to_string())) {
        Ok(manifest) => json!({"log": logged, "snapshot": manifest.snapshot, "raised": null}),
        Err(error) => json!({"log": logged, "snapshot": null, "raised": [error.exception, error.text]}),
    }
}

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let answered = match request["kind"].as_str() {
            Some("http-error") => {
                let raised = http_error(u16::try_from(request["status"].as_u64().unwrap_or_default()).unwrap_or_default());
                json!({"raised": [raised.exception, raised.text]})
            }
            _ => answer(&request),
        };
        let _ = writeln!(out, "{answered}");
    }
}
