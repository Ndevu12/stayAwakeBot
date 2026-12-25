//! Print, for each JSON request on standard input, what git would execute for the working tree it
//! names, in the form main's test helper writes it. Used to compare with `main`.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::Path;

use saw_git::exec_surface::places::shown;
use saw_git::exec_surface::{ExecSurface, read_exec_surface};
use saw_git::{Folders, Git};
use serde_json::{Value, json};

fn written(surface: &ExecSurface) -> Value {
    let path = |path: &Path| shown(path);
    json!({
        "work_tree": path(&surface.work_tree),
        "git_dir": surface.git_dir.as_deref().map(path),
        "common_dir": surface.common_dir.as_deref().map(path),
        "git_dirs": surface.git_dirs.iter().map(|git_dir| path(git_dir)).collect::<Vec<_>>(),
        "work_trees": surface.work_trees.iter().map(|(git_dir, tree)| json!([path(git_dir), path(tree)])).collect::<Vec<_>>(),
        "commands": surface.commands.iter().map(|command| json!({
            "key": command.key, "value": command.value, "source": path(&command.source), "runs": command.runs.name(),
            "fires_on_its_own": command.fires_on_its_own, "command": command.command, "git_dir": path(&command.git_dir),
        })).collect::<Vec<_>>(),
        "hooks": surface.hooks.iter().map(|hook| json!({"name": hook.name, "path": path(&hook.path), "runs": hook.runs})).collect::<Vec<_>>(),
        "includes": surface.includes.iter().map(|include| json!({"source": path(&include.source), "target": path(&include.target)})).collect::<Vec<_>>(),
        "unexamined": surface.unexamined,
    })
}

fn main() -> Result<(), String> {
    let inherited: BTreeMap<std::ffi::OsString, std::ffi::OsString> = saw_platform::env::Environment::from_process().os_variables().clone();
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let text = |key: &str| request[key].as_str().unwrap_or_default().to_string();
        let folders = Folders { empty_hooks: text("empty_hooks").into(), neutral: text("neutral").into() };
        for folder in [&folders.empty_hooks, &folders.neutral] {
            std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
        }
        let git = Git::new(folders, inherited.clone());
        let surface = read_exec_surface(&git, None, Path::new(&text("work_tree")));
        writeln!(out, "{}", surface.as_ref().map_or(Value::Null, written)).map_err(|e| e.to_string())?;
    }
    Ok(())
}
