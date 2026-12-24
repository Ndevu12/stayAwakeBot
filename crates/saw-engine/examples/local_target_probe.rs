//! Builds a local target over the folder a request on standard input names and prints the links it
//! gives the matchers, in JSON. Used to compare the engine's local target with main's.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::PathBuf;

use serde_json::{Value as Json, json};

use saw_detect::matchers::Target;
use saw_detect::matchers::symlink::Links;
use saw_engine::examiner::folder::Folder;
use saw_engine::examiner::local::{GitAccess, LocalTarget};
use saw_engine::policy::ScanOptions;
use saw_platform::env::Environment;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Sandbox;
use saw_utils::encodings::surrogate_text::SurrogateText;

fn main() -> Result<(), String> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).map_err(|error| error.to_string())?;
    let request: Json = serde_json::from_str(&input).map_err(|error| error.to_string())?;
    let options = ScanOptions {
        exclude_dirs: texts(&request["exclude_dirs"]).into_iter().collect::<BTreeSet<_>>(),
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
    let root = PathBuf::from(request["root"].as_str().ok_or("root")?);
    let whole = Folder::new(root, "folder".into(), request["within"].as_str().map(PathBuf::from), &options);
    let folder = match request["include_only"].as_array() {
        Some(names) => whole.narrowed_to(texts(&Json::Array(names.clone())).into_iter().map(SurrogateText::Text).collect()),
        None => whole,
    };
    let access = GitAccess { git: &git, pass: None, scratch, copies: None };
    let mut target = LocalTarget::new(folder, &options, PathBuf::from("/nonexistent-home"), Some(access));
    if request["names_one_file"].as_bool() == Some(true) {
        target = target.naming_one_file();
    }
    println!("{}", links_answer(target.links()));
    Ok(())
}

fn links_answer(links: Links) -> Json {
    match links {
        Links::RootUnresolved => json!({"root_unresolved": true}),
        Links::Stored(stored) => json!({"stored": stored}),
        Links::OnDisk { root, runs_from, links } => {
            let shown = |text: &saw_utils::encodings::surrogate_text::SurrogateText| text.with_surrogates_replaced();
            let mut runs_from: Vec<String> = runs_from.iter().map(shown).collect();
            runs_from.sort();
            let links: Vec<Json> =
                links.into_iter().map(|link| json!([shown(&link.path), shown(&link.target), shown(&link.resolved), link.names_folder, link.name_left_out])).collect();
            json!({"root": shown(&root), "runs_from": runs_from, "links": links})
        }
    }
}

fn texts(value: &Json) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|text| text.as_str().map(String::from)).collect()
}
