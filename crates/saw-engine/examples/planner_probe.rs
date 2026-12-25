//! Answers each planning question a request on standard input asks and prints the answers as JSON.
//! Used to compare the engine's planner with main's.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{Value as Json, json};

use saw_engine::planner::{LocalPlanner, PlannedTarget, bare_run_targets, no_repository_in};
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
    let home = sandbox.env().home();
    let planner = LocalPlanner::new(&git, None, home.clone(), &options);
    let questions = request["questions"].as_array().cloned().unwrap_or_default();
    let answers = questions.iter().map(|question| answer(&planner, &home, question)).collect::<Result<Vec<_>, _>>()?;
    println!("{}", Json::Array(answers));
    Ok(())
}

fn answer(planner: &LocalPlanner<'_>, home: &Path, question: &Json) -> Result<Json, String> {
    let configured = texts(&question["patterns"]);
    let patterns: Vec<SurrogateText> = configured.iter().map(SurrogateText::from).collect();
    Ok(match question["ask"].as_str() {
        Some("discover") => {
            let found = planner.discover_local_repos(&patterns);
            json!({"repositories": shown_all(&found.repositories), "unreadable": shown_all(&found.unreadable)})
        }
        Some("resolve") => {
            let plan = planner.resolve_local_targets(&patterns).map_err(|error| error.to_string())?;
            json!({"targets": plan.targets.iter().map(described).collect::<Vec<_>>(), "unsearched": shown_all(&plan.unsearched)})
        }
        Some("is_a_repository") => json!(planner.is_a_repository(&path(&question["path"])?)),
        Some("enclosing_repo_root") => {
            let start = match question["path"].as_str() {
                Some(start) => PathBuf::from(start),
                None => std::env::current_dir().map_err(|error| error.to_string())?,
            };
            json!(shown(&planner.enclosing_repo_root(&start)))
        }
        Some("bare_run_targets") => json!(bare_run_targets(&configured, home).iter().map(SurrogateText::with_surrogates_replaced).collect::<Vec<_>>()),
        Some("no_repository_in") => {
            let text = |name: &str| question[name].as_str().unwrap_or_default().to_string();
            json!(no_repository_in(&patterns, home, &text("so_nothing_was"), &text("name_one")))
        }
        other => return Err(format!("no such question: {other:?}")),
    })
}

fn described(target: &PlannedTarget) -> Json {
    json!({
        "root": shown(&target.root),
        "include_only": target.include_only.as_deref().map(shown_all),
        "kind": target.kind.name(),
        "within": target.within.as_deref().map(shown),
        "unread_destination": target.unread_destination,
        "rooted_at_a_repository": target.rooted_at_a_repository,
        "is_repo": target.is_repo(),
        "names_one_file": target.names_one_file(),
        "paths_are_project_relative": target.paths_are_project_relative(),
        "scan_root": shown(&target.scan_root()),
        "label": shown(&target.label()),
        "skipped": target.skipped(),
        "where_paths_are_from": target.where_paths_are_from(),
        "unlooked_at": target.unlooked_at(),
        "destination_note": target.destination_note(),
    })
}

fn path(value: &Json) -> Result<PathBuf, String> {
    value.as_str().map(PathBuf::from).ok_or_else(|| "a path".to_string())
}

fn shown(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn shown_all(paths: &[PathBuf]) -> Vec<String> {
    paths.iter().map(|path| shown(path)).collect()
}

fn texts(value: &Json) -> Vec<String> {
    value.as_array().into_iter().flatten().filter_map(|text| text.as_str().map(String::from)).collect()
}
