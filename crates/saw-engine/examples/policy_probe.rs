//! Answers requests read one per line in JSON: resolves the policy a request names and writes the
//! notices and the policy, or null when the run must stop.

use std::io::{self, BufRead, Write};
use std::path::Path;

use serde_json::{Value as Json, json};

use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_utils::json::writing::{Style, to_string};

fn main() {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let request: Json = serde_json::from_str(&line.expect("a request line")).expect("a JSON request");
        let path = |name: &str| request[name].as_str().map(Path::new);
        let switch = |name: &str| request["switches"][name].as_bool().unwrap_or(false);
        let resolution = resolve(&PolicyRequest {
            named_config: path("named"),
            installed_with: path("installed_with"),
            working_folder: path("working_folder").expect("a working folder"),
            acts_on: request["acts_on"].as_str().unwrap_or("the current repository"),
            switches: Switches { no_advisories: switch("no_advisories"), external_audit: switch("external_audit"), deep: switch("deep"), history: switch("history"), branches: switch("branches"),
                jobs: request["switches"]["jobs"].as_u64(), without_test_signatures: false },
        });
        let policy = resolution.policy.map(|policy| {
            let options = policy.options();
            let allowlist: Json = serde_json::from_str(&to_string(policy.allowlist(), Style::LINE).expect("an allowlist")).expect("JSON");
            json!({
                "config": policy.config().map(|config| config.display().to_string()),
                "exclude_dirs": options.exclude_dirs, "keep_dirs": options.keep_dirs,
                "max_file_bytes": options.max_file_bytes, "remote_clone_depth": options.remote_clone_depth,
                "scan_build_outputs": options.scan_build_outputs, "deep": options.deep, "history": options.history,
                "dependency_advisories": options.dependency_advisories, "external_audit": options.external_audit,
                "jobs": policy.jobs(), "require_db": policy.requires_advisory_db(), "allowlist": allowlist,
                "signatures": policy.signatures().every_signature().iter().map(|signature| signature.id()).collect::<Vec<_>>(),
            })
        });
        writeln!(out, "{}", json!({"notices": resolution.notices, "policy": policy})).expect("an answer written");
    }
}
