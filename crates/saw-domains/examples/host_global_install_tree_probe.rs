//! Answer, in this process's environment, which global install trees the check reads, the audit
//! document it gives, or how a path's variables expand. Used to compare with `main`.
//!
//! A location is held by a saw control when it is outside the sandbox the case names, or when a
//! sibling `<location>.controlled` exists.

use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use saw_domains::host::global_install_tree::global_module_roots;
use saw_domains::host::host_artifacts::HostFacts;
use saw_platform::env::Environment;
use saw_platform::files::path_text;
use saw_platform::search_paths::variable;
use saw_utils::json::writing::{Style, to_string};
use saw_utils::path_variables::expanded_variables;
use serde_json::Value;

/// Give the check's audit document in JSON. Takes the host's facts, whether a location is held by a
/// saw control and the folder the run works in. Returns the text, or why it could not be written.
#[cfg(unix)]
fn audit_document(host: &HostFacts, held_by_us: &dyn Fn(&Path) -> bool, working_folder: &Path) -> Result<String, String> {
    use saw_detect::dependencies::advisories::store::AdvisoryStore;
    use saw_detect::dependencies::advisories::{CacheStatus, load_corpus};
    use saw_detect::matchers::content::Corroborators;
    use saw_detect::signatures::Signature;
    use saw_domains::host::document::as_document;
    use saw_domains::host::global_install_tree::{GlobalTreeParts, global_install_tree_outcome, global_tree_audit};
    use saw_engine::policy::{PolicyRequest, Switches, resolve};

    let resolution = resolve(&PolicyRequest { named_config: None, installed_with: None, working_folder, acts_on: "the host", switches: Switches::default() });
    let policy = resolution.policy.ok_or_else(|| resolution.notices.join("; "))?;
    let database = host.environment.get("SAW_ADVISORY_CACHE_DIR").map(PathBuf::from).ok_or("SAW_ADVISORY_CACHE_DIR")?;
    let stores = Box::new(move |signatures: &[Signature]| {
        let (folder, reported) = (database.clone(), database.clone());
        AdvisoryStore::new(signatures, Box::new(move || load_corpus(&folder).corpus), Box::new(move || Ok(CacheStatus::Absent { cache_dir: reported.clone() })))
    });
    let audit = global_tree_audit(Corroborators::new(Box::new(|_| false)), policy.signatures(), stores, path_text(&host.home));
    let parts = GlobalTreeParts { audit: &audit, signatures: policy.signatures(), held_by_us };
    to_string(&as_document(&[global_install_tree_outcome(host, &parts)], ""), Style::INDENTED).map_err(|error| error.to_string())
}

/// Give the audit document of the check. The package audit does not run on this system yet.
#[cfg(not(unix))]
fn audit_document(_host: &HostFacts, _held_by_us: &dyn Fn(&Path) -> bool, _working_folder: &Path) -> Result<String, String> {
    Err("the installed package audit does not run on this system yet".to_string())
}

fn main() -> Result<(), String> {
    let mut text = String::new();
    io::stdin().read_to_string(&mut text).map_err(|error| error.to_string())?;
    let case: Value = serde_json::from_str(&text).map_err(|error| error.to_string())?;
    let sandbox = PathBuf::from(case["sandbox"].as_str().ok_or("sandbox")?);
    let environment = Environment::from_process();
    let working_folder = std::env::current_dir().map_err(|error| error.to_string())?;
    let host = HostFacts::of_this_host(environment.clone(), working_folder.clone());
    let held_by_us = |location: &Path| {
        let mut marked = OsString::from(location.as_os_str());
        marked.push(".controlled");
        !location.starts_with(&sandbox) || Path::new(&marked).exists()
    };
    let answer = match case["action"].as_str() {
        Some("expand") => {
            let value_of = |name: &str| variable(environment.variables(), name).map(String::from);
            let windows = case["windows"].as_bool().unwrap_or(false);
            to_string(&expanded_variables(case["text"].as_str().unwrap_or_default(), &value_of, windows).map_err(|error| error.to_string())?, Style::LINE)
        }
        Some("roots") => {
            let roots = global_module_roots(&host, &held_by_us).map_err(|error| error.to_string())?;
            to_string(&roots.iter().map(|root| path_text(root)).collect::<Vec<_>>(), Style::LINE)
        }
        _ => to_string(&audit_document(&host, &held_by_us, &working_folder)?, Style::LINE),
    };
    println!("{}", answer.map_err(|error| error.to_string())?);
    Ok(())
}
