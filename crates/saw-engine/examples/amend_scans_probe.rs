//! Prints what the engine finds in stored versions scanned with the payload matchers alone, and in
//! the files a commit records scanned in a plain folder, in the words the differential test compares.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value as Json, json};

use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_engine::scan::{BatchScan, ScanSession};
use saw_git::pushed::{Introduced, Role};
use saw_model::finding::Finding;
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
    let repo = PathBuf::from(request["repo"].as_str().ok_or("repo")?);
    let working_folder = std::env::current_dir().map_err(|error| error.to_string())?;
    let resolution = resolve(&PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: &working_folder, acts_on: "the folder", switches: Switches::default() });
    let policy = resolution.policy.ok_or_else(|| resolution.notices.join("; "))?;
    let now = Now { utc_microseconds: 0, local_offset_seconds: 0 };
    let session = ScanSession::open(Environment::from_process(), &policy, now, Deadline::none(), Arc::new(NoneInstalled)).map_err(|error| error.to_string())?;
    let versions: Vec<Introduced> = request["versions"].as_array().map(|listed| listed.iter().map(introduced).collect()).unwrap_or_default();
    let batches: Vec<Json> = session.payload_versions(&policy, &repo, &versions).iter().map(|batch| batch_in_mains_words(&batch.scan)).collect();
    let committed = request["commit"].as_str().map(|commit| {
        session.local_run(&policy, false).committed_files(&repo, commit).map_or(Json::Null, |result| {
            json!({"error": result.error_besides_unchecked_merges(), "findings": sorted_findings(result.findings.iter())})
        })
    });
    session.release();
    println!("{}", json!({"batches": batches, "committed": committed}));
    Ok(())
}

/// Read one version the request names.
fn introduced(entry: &Json) -> Introduced {
    Introduced {
        path: entry["path"].as_str().unwrap_or_default().into(),
        oid: entry["oid"].as_str().unwrap_or_default().to_string(),
        link: entry["link"].as_bool() == Some(true),
        commit: String::new(),
        role: Role::NewWork,
        executable: entry["executable"].as_bool() == Some(true),
    }
}

/// Write one batch's scan in the words the differential test compares.
fn batch_in_mains_words(scan: &BatchScan) -> Json {
    let mut findings: Vec<Json> = scan.findings.iter().map(|(finding, place)| json!([finding.signature_id, finding.shown_path(), finding.confidence.name(), place])).collect();
    findings.sort_by_key(Json::to_string);
    json!({"findings": findings, "unread": scan.unread, "outside_git": scan.outside_git, "runnable": scan.runnable})
}

/// List findings as signature, path and confidence, in order.
fn sorted_findings<'f>(findings: impl Iterator<Item = &'f Finding>) -> Vec<Json> {
    let mut listed: Vec<Json> = findings.map(|finding| json!([finding.signature_id, finding.shown_path(), finding.confidence.name()])).collect();
    listed.sort_by_key(Json::to_string);
    listed
}
