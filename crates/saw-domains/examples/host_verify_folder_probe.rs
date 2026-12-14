//! Content-verify the folders named on standard input, given as JSON lines, with every matcher saw
//! examines with and the signatures of the config the first argument names. Answers the
//! verification's account of each folder, what the host drop-files check reads of it, or the
//! application-bundle check run with it. Used to compare with `main`.

use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::signatures::Signature;
use saw_domains::host::app_bundle::check_app_bundles;
use saw_domains::host::app_bundle::marker_scan::FolderVerdict;
use saw_domains::host::app_bundle::roots::BundleBases;
use saw_domains::host::host_artifacts::FolderScan;
use saw_domains::host::outcome::CheckStopped;
use saw_domains::host::verify_folder::{DEFAULT_MAX_FILES, FolderVerifier};
use saw_engine::examiner::local::GitAccess;
use saw_engine::examiner::registry::{MatcherInputs, every_matcher};
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use saw_platform::sandbox::Sandbox;
use saw_utils::json::writing::{Style, to_string};
use serde_json::{Value, json};

fn text(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

fn paths(value: &Value) -> Vec<PathBuf> {
    value.as_array().into_iter().flatten().map(|item| PathBuf::from(text(item))).collect()
}

fn bases_from(value: &Value) -> BundleBases {
    let packaged = value["packaged"].as_array().into_iter().flatten();
    BundleBases {
        bundles: paths(&value["bundles"]),
        packaged: packaged.map(|item| (PathBuf::from(text(&item[0])), item[1].as_array().into_iter().flatten().map(text).collect())).collect(),
        data: paths(&value["data"]),
    }
}

fn verdict_json(verdict: &FolderVerdict) -> Value {
    json!({
        "files": verdict.files, "markers": verdict.markers, "scanned_clean": verdict.scanned_clean, "too_large": verdict.too_large,
        "partial": verdict.partial, "error": verdict.error, "unread": verdict.unread,
    })
}

fn scan_json(scan: &FolderScan) -> Value {
    let unread: Vec<String> = scan.unread.iter().map(|unread| unread.with_surrogates_replaced()).collect();
    json!({
        "files": scan.files, "markers": scan.markers, "scanned_clean": scan.scanned_clean, "too_large": scan.too_large,
        "partial": scan.partial, "unread": unread,
    })
}

fn main() -> Result<(), String> {
    let config = PathBuf::from(std::env::args().nth(1).ok_or("the config to read")?);
    let working_folder = std::env::current_dir().map_err(|error| error.to_string())?;
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: &working_folder, acts_on: "the folder", switches: Switches::default() };
    let resolution = resolve(&request);
    let policy = resolution.policy.ok_or_else(|| resolution.notices.join("; "))?;
    let every: Vec<Signature> = policy.signatures().every_signature().into_iter().cloned().collect();
    let sandbox = Sandbox::new(Environment::from_process());
    let scratch = sandbox.scratch();
    let folders = Folders {
        empty_hooks: scratch.new_dir("git hooks", None).map_err(|error| error.to_string())?,
        neutral: scratch.new_dir("git neutral", None).map_err(|error| error.to_string())?.join("dir"),
    };
    std::fs::create_dir_all(&folders.neutral).map_err(|error| error.to_string())?;
    let git = Git::new(folders, sandbox.env().os_variables().clone());
    let now: Now = saw_platform::clock::now().map_err(|error| error.to_string())?;
    let matchers = every_matcher(&MatcherInputs {
        every_signature: &every,
        environment: sandbox.env(),
        advisories: sandbox.stores().advisories(),
        now,
        warn: Rc::new(|warning| eprintln!("{warning}")),
    });
    let verifier = |max_files: usize| FolderVerifier {
        signatures: policy.signatures(),
        matchers: &matchers,
        git: GitAccess { git: &git, pass: None, scratch },
        home: sandbox.env().home(),
        max_files,
    };
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.map_err(|error| error.to_string())?).map_err(|error| error.to_string())?;
        let folder = PathBuf::from(text(&request["path"]));
        let most = request["max_files"].as_u64().map_or(DEFAULT_MAX_FILES, |most| most as usize);
        let answer = match request["ask"].as_str().unwrap_or_default() {
            "verify" => verdict_json(&verifier(most).verify(&folder)),
            "artifact_scan" => scan_json(&FolderScan::from(&verifier(most).verify(&folder))),
            "app_bundles" => {
                let verifying = verifier(most);
                let scanner = |module: &Path| -> Result<FolderVerdict, CheckStopped> { Ok(verifying.verify(module)) };
                let issues = check_app_bundles(&bases_from(&request["bases"]), Some(&scanner));
                Value::String(to_string(&issues, Style::LINE).map_err(|error| error.to_string())?)
            }
            _ => Value::Null,
        };
        println!("{answer}");
    }
    Ok(())
}
