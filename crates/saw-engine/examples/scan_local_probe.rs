//! Plans the local targets a request on standard input names, scans each as main's worker does, and
//! prints each target's result in main's form: with every matcher saw examines with when the request
//! asks for the registry, else with the matchers that need no advisory store, stood in for as main's
//! tests stand them in. A request naming a fix copy scans that copy as its repository at a revision.
//! Used to compare the engine's scan of local targets with main's.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;
use std::rc::Rc;

use serde_json::Value as Json;

use saw_detect::dependencies::advisories::SharedAdvisories;
use saw_detect::dependencies::advisories::iso_time::Now;
use saw_detect::signatures::Signature;
use saw_engine::examiner::registry::{MatcherInputs, every_matcher};
use saw_engine::examiner::local::GitAccess;
use saw_engine::planner::{LocalPlanner, PlannedTarget};
use saw_engine::policy::{PolicyRequest, ScanOptions, Switches, resolve};
use saw_engine::scan::LocalScan;
use saw_model::documents::scan::TargetResult;
use saw_platform::deadline::Deadline;
use saw_platform::env::Environment;
use saw_platform::files::path_text;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Sandbox;
use saw_utils::encodings::surrogate_text::SurrogateText;

#[path = "support/stand_in_matchers.rs"]
mod stand_in_matchers;

use stand_in_matchers::matchers;

fn main() -> Result<(), String> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).map_err(|error| error.to_string())?;
    let request: Json = serde_json::from_str(&input).map_err(|error| error.to_string())?;
    let config = PathBuf::from(request["config"].as_str().ok_or("config")?);
    let working_folder = std::env::current_dir().map_err(|error| error.to_string())?;
    let resolution = resolve(&PolicyRequest {
        named_config: Some(&config),
        installed_with: None,
        working_folder: &working_folder,
        acts_on: "the folder",
        switches: Switches::default(),
    });
    let policy = resolution.policy.ok_or_else(|| resolution.notices.join("; "))?;
    let registry = request["registry"].as_bool() == Some(true);
    let examined = texts(&request["matchers"]);
    let signatures = policy.signatures().only(|name| registry || examined.iter().any(|kept| kept == name));
    let every: Vec<Signature> = signatures.every_signature().into_iter().cloned().collect();
    let options = ScanOptions {
        exclude_dirs: texts(&request["exclude_dirs"]).into_iter().collect::<BTreeSet<_>>(),
        exclude_dirs_named: false,
        keep_dirs: BTreeSet::new(),
        max_file_bytes: 2_000_000,
        remote_clone_depth: 50,
        scan_build_outputs: false,
        deep: false,
        history: request["history"].as_bool() == Some(true),
        branches: false,
        dependency_advisories: registry,
        external_audit: false,
    };
    let sandbox = Sandbox::new(Environment::from_process());
    let scratch = sandbox.scratch();
    let _released_at_end = saw_platform::sandbox::scratch::ReleaseOnDrop(scratch);
    let folders = Folders {
        empty_hooks: scratch.new_dir("git hooks", None).map_err(|error| error.to_string())?,
        neutral: scratch.new_dir("git neutral", None).map_err(|error| error.to_string())?.join("dir"),
    };
    std::fs::create_dir_all(&folders.neutral).map_err(|error| error.to_string())?;
    let git = Git::new(folders, sandbox.env().os_variables().clone());
    let home = sandbox.env().home();
    let planner = LocalPlanner::new(&git, None, home.clone(), &options);
    let targets = match request["fix_copy"].as_object() {
        Some(fix_copy) => {
            let text = |key: &str| fix_copy.get(key).and_then(Json::as_str).map(String::from).ok_or(format!("fix_copy.{key}"));
            vec![PlannedTarget::fix_copy(text("copy")?.into(), text("repository")?.into(), text("revision")?)]
        }
        None => planner.resolve_local_targets(&texts(&request["patterns"]).iter().map(SurrogateText::from).collect::<Vec<_>>()).map_err(|error| error.to_string())?.targets,
    };
    let matchers = if registry {
        every_matcher(&MatcherInputs {
            every_signature: &every,
            environment: sandbox.env(),
            advisories: &SharedAdvisories::in_folder(
                sandbox.stores().advisories(),
                Now {
                    utc_microseconds: i128::from(request["now"][0].as_i64().unwrap_or_default()),
                    local_offset_seconds: request["now"][1].as_i64().unwrap_or_default(),
                },
            ),
            warn: Rc::new(|warning| eprintln!("{warning}")),
        })
    } else {
        matchers(&every)
    };
    let scan = LocalScan {
        planner: &planner,
        options: &options,
        signatures: &signatures,
        matchers: &matchers,
        allowlist: policy.allowlist(),
        home: home.clone(),
        git: Some(GitAccess { git: &git, pass: None, scratch, copies: None }),
        date_findings: request["date_findings"].as_bool() == Some(true),
        deadline: Deadline::none(),
    };
    let shown_home = path_text(&home);
    let results: Vec<TargetResult> = targets
        .iter()
        .map(|planned| {
            let display = path_text(&planned.label()).view().replace_text(shown_home.view(), "~");
            TargetResult::from(&scan.scan(planned, &display))
        })
        .collect();
    println!("{}", serde_json::to_string(&results).map_err(|error| error.to_string())?);
    Ok(())
}

fn texts(value: &Json) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|text| text.as_str().map(String::from)).collect()
}
