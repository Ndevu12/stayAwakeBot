//! Print, for each JSON request on standard input naming a `root`, a `commit` and saw's `empty_hooks`
//! and `neutral` folders, whether the working tree holds that commit, null when git could not say.

use std::io::{self, BufRead, Write};
use std::path::Path;

use saw_git::repository_queries::RepositoryQueries;
use saw_git::working_tree::holds_its_commit;
use saw_git::{Folders, Git};
use serde_json::{Value, json};

fn main() -> Result<(), String> {
    let inherited = saw_platform::env::Environment::from_process().os_variables().clone();
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let text = |key: &str| request[key].as_str().unwrap_or_default().to_string();
        let folders = Folders { empty_hooks: text("empty_hooks").into(), neutral: text("neutral").into() };
        for folder in [&folders.empty_hooks, &folders.neutral] {
            std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
        }
        let git = Git::new(folders, inherited.clone());
        let root = text("root");
        let holds = holds_its_commit(&RepositoryQueries::new(&git, None, Path::new(&root)), Path::new(&root), &text("commit"));
        writeln!(out, "{}", json!({"holds": holds})).map_err(|e| e.to_string())?;
    }
    Ok(())
}
