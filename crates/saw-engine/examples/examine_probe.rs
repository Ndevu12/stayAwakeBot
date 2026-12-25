//! Examines the folder a request on standard input names with the matchers that need no advisory
//! store, asking git about it, judges what they found, and prints the result in main's form. Used to
//! compare the engine's examination with main's scan of a target.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;

use serde_json::Value as Json;

use saw_detect::signatures::Signature;
use saw_engine::examiner::examine::examine;
use saw_engine::examiner::folder::Folder;
use saw_engine::examiner::local::{GitAccess, LocalTarget};
use saw_engine::examiner::stored_tree::StoredTree;
use saw_engine::judge::judge;
use saw_engine::policy::{PolicyRequest, ScanOptions, Switches, resolve};
use saw_model::documents::scan::TargetResult;
use saw_platform::env::Environment;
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
    let root = PathBuf::from(request["root"].as_str().ok_or("root")?);
    let config = PathBuf::from(request["config"].as_str().ok_or("config")?);
    let resolution = resolve(&PolicyRequest {
        named_config: Some(&config),
        installed_with: None,
        working_folder: &root,
        acts_on: "the folder",
        switches: Switches::default(),
    });
    let policy = resolution.policy.ok_or_else(|| resolution.notices.join("; "))?;
    let signatures = policy.signatures();
    let every: Vec<Signature> = signatures.every_signature().into_iter().cloned().collect();
    let options = ScanOptions {
        exclude_dirs: ["node_modules", ".git", "dist"].map(String::from).into_iter().collect::<BTreeSet<_>>(),
        exclude_dirs_named: false,
        keep_dirs: BTreeSet::new(),
        max_file_bytes: request["max_file_bytes"].as_i64().unwrap_or(2_000_000),
        remote_clone_depth: 50,
        scan_build_outputs: false,
        deep: false,
        history: false,
        branches: false,
        dependency_advisories: false,
        external_audit: false,
    };
    let whole = Folder::new(root.clone(), "repo".into(), None, &options);
    let folder = match request["include_only"].as_array() {
        Some(names) => whole.narrowed_to(names.iter().filter_map(|name| name.as_str().map(|name| SurrogateText::Text(name.into()))).collect()),
        None => whole,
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
    let home = PathBuf::from(request["home"].as_str().unwrap_or("/nonexistent-home"));
    let target = LocalTarget::new(folder, &options, home, Some(GitAccess { git: &git, pass: None, scratch, copies: None }));
    let target = match request["stored_tree"].as_bool() {
        Some(true) => target.reading_the_stored_tree(StoredTree::new(&root, &git, None, None, &options)),
        _ => target,
    };
    let evidence = examine(&target, &matchers(&every), signatures);
    let mut judged = judge(evidence, policy.allowlist(), &signatures.every_signature());
    if request["date_findings"].as_bool() == Some(true) {
        target.date(&mut judged);
    }
    println!("{}", serde_json::to_string(&TargetResult::from(&judged)).map_err(|error| error.to_string())?);
    Ok(())
}
