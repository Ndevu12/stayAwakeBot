//! Prints whether each piece of content a request on standard input names still confirms a payload
//! when written alone at its path, in the words the differential test compares.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value as Json;

use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::{ContentVerdict, ScanSession, WrittenAs};
use saw_platform::deadline::Deadline;
use saw_platform::env::Environment;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_utils::local_time::Now;

/// Auditors none of which is installed.
struct NoneInstalled;

impl AuditorPrograms for NoneInstalled {
    fn installed(&self, _name: &str) -> bool {
        false
    }

    fn inside(&self, _name: &str, _folder: &Path) -> bool {
        false
    }

    fn printed(&self, _argv: &[String], _folder: &Path) -> Option<Vec<u8>> {
        None
    }
}

fn main() -> Result<(), String> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).map_err(|error| error.to_string())?;
    let request: Json = serde_json::from_str(&input).map_err(|error| error.to_string())?;
    let config = PathBuf::from(request["config"].as_str().ok_or("config")?);
    let working_folder = std::env::current_dir().map_err(|error| error.to_string())?;
    let resolution = resolve(&PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: &working_folder, acts_on: "the folder", switches: Switches::default() });
    let policy = resolution.policy.ok_or_else(|| resolution.notices.join("; "))?;
    let now = Now { utc_microseconds: 0, local_offset_seconds: 0 };
    let session = ScanSession::open(Environment::from_process(), &policy, now, Deadline::none(), Arc::new(NoneInstalled)).map_err(|error| error.to_string())?;
    let mut answers = Vec::new();
    for case in request["cases"].as_array().ok_or("cases")? {
        let content = hex_bytes(case["content_hex"].as_str().ok_or("content_hex")?)?;
        let written_as = if case["link"].as_bool() == Some(true) { WrittenAs::Link } else { WrittenAs::File };
        let path = PathBuf::from(case["path"].as_str().ok_or("path")?);
        answers.push(in_mains_words(session.content_confirms(&policy, &content, &path, written_as)));
    }
    session.release();
    println!("{}", Json::Array(answers));
    Ok(())
}

/// Write a verdict in the words the differential test compares.
fn in_mains_words(verdict: ContentVerdict) -> Json {
    match verdict {
        ContentVerdict::Confirms(id) => Json::String(id),
        ContentVerdict::Clean => Json::Null,
        ContentVerdict::CouldNotWrite => Json::String("materialize-error".to_string()),
        ContentVerdict::CouldNotScan => Json::String("scan-error".to_string()),
    }
}

/// Read bytes written as hex.
fn hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(text.get(at..at + 2).ok_or("odd hex")?, 16).map_err(|error| error.to_string())).collect()
}
