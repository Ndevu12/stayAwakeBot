//! Reads the first bytes of one file a repository's HEAD holds, named on standard input, and prints
//! them in hex, or null, with what could not be read.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;

use serde_json::{Value as Json, json};

use saw_detect::matchers::FilePath;
use saw_engine::examiner::folder::Gaps;
use saw_engine::examiner::stored_tree::StoredTree;
use saw_engine::policy::ScanOptions;
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use saw_platform::sandbox::Sandbox;

fn main() -> Result<(), String> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).map_err(|error| error.to_string())?;
    let request: Json = serde_json::from_str(&input).map_err(|error| error.to_string())?;
    let root = PathBuf::from(request["root"].as_str().ok_or("root")?);
    let name = FilePath::of_text(request["name"].as_str().ok_or("name")?);
    let limit = request["limit"].as_u64().map(|limit| usize::try_from(limit).unwrap_or(usize::MAX));
    let options = ScanOptions {
        exclude_dirs: BTreeSet::new(),
        exclude_dirs_named: false,
        keep_dirs: BTreeSet::new(),
        max_file_bytes: 2_000_000,
        remote_clone_depth: 50,
        scan_build_outputs: false,
        deep: false,
        history: false,
        branches: false,
        dependency_advisories: false,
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
    let tree = StoredTree::new(&root, &git, None, None, &options);
    let gaps = Gaps::default();
    let bytes = tree.read_bytes(&name, limit, &gaps);
    let hex = bytes.map(|bytes| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>());
    println!("{}", json!({"bytes": hex, "read_errors": gaps.read_errors()}));
    Ok(())
}
