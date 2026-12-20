//! Print, for each JSON request on standard input naming a `root`, a `commit`, `empty_hooks` and
//! `neutral`, why the open folder was not put back on the commit, empty once it is.

use std::io::{self, BufRead, Write};
use std::path::Path;

use saw_git::governed::in_progress::restore;
use saw_git::{Folders, Git};
use saw_platform::env::Environment;
use saw_platform::sandbox::Sandbox;
use serde_json::{Value, json};

fn main() -> Result<(), String> {
    let environment = Environment::from_process();
    let inherited = environment.os_variables().clone();
    let sandbox = Sandbox::new(environment);
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let text = |key: &str| request[key].as_str().unwrap_or_default().to_string();
        let folders = Folders { empty_hooks: text("empty_hooks").into(), neutral: text("neutral").into() };
        for folder in [&folders.empty_hooks, &folders.neutral] {
            std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
        }
        let git = Git::new(folders, inherited.clone());
        let reason = restore(&git, sandbox.scratch(), Path::new(&text("root")), &text("commit")).err().unwrap_or_default();
        writeln!(out, "{}", json!({"reason": reason})).map_err(|e| e.to_string())?;
    }
    Ok(())
}
