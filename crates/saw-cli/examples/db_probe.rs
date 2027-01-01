//! Answers requests read one per line in JSON: runs the `saw db` command line a request gives, with
//! the environment and the moment it gives, serving each ecosystem's export from the archive it
//! names or refusing it with the HTTP status it names, and prints what the run wrote and its exit
//! status. Used to compare with `main` without reaching the advisory host.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use serde_json::{Value as Json, json};

use saw_cli::arguments::{self, Outcome};
use saw_cli::commands;
use saw_cli::commands::db::{self, DbRun};
use saw_engine::policy::advisory_update::{ExportSource, Raised, refused_download};
use saw_platform::env::Environment;
use saw_utils::local_time::Now;

/// Serves the archive a request names for each ecosystem, or refuses it with the status it names.
struct ServedExports {
    archives: BTreeMap<String, PathBuf>,
    refusals: BTreeMap<String, u16>,
}

impl ExportSource for ServedExports {
    fn save_export(&self, bucket: &str, archive_path: &Path) -> Result<(), Raised> {
        if let Some(status) = self.refusals.get(bucket) {
            return Err(refused_download(*status));
        }
        let served = self.archives.get(bucket).ok_or_else(|| Raised::new("URLError", format!("no archive is served for {bucket}")))?;
        fs::copy(served, archive_path).map(|_| ()).map_err(|error| Raised::new("OSError", error.to_string()))
    }
}

fn texts(field: &Json) -> BTreeMap<String, String> {
    field.as_object().into_iter().flatten().map(|(key, value)| (key.clone(), value.as_str().unwrap_or_default().to_string())).collect()
}

fn answer(request: &Json) -> Json {
    let argv: Vec<String> = request["argv"].as_array().into_iter().flatten().filter_map(|word| word.as_str().map(String::from)).collect();
    let Ok(Outcome::Run(parsed)) = arguments::parse(&commands::root(), &argv) else { return json!({"refused": true}) };
    let exports = ServedExports {
        archives: texts(&request["archives"]).into_iter().map(|(bucket, path)| (bucket, PathBuf::from(path))).collect(),
        refusals: request["refusals"].as_object().into_iter().flatten().map(|(bucket, status)| (bucket.clone(), u16::try_from(status.as_u64().unwrap_or_default()).unwrap_or_default())).collect(),
    };
    let environment = Environment::from_variables(texts(&request["env"]));
    let now = Now { utc_microseconds: i128::from(request["now"][0].as_i64().unwrap_or_default()), local_offset_seconds: request["now"][1].as_i64().unwrap_or_default() };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let status = db::run(&parsed, &DbRun { environment: &environment, now, exports: &exports, output_is_terminal: false, error_is_terminal: false }, &mut out, &mut err);
    json!({"stdout": String::from_utf8_lossy(&out), "stderr": String::from_utf8_lossy(&err), "status": status})
}

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
        let _ = writeln!(out, "{}", answer(&request));
    }
}
