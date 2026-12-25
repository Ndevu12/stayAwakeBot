//! Read cases as JSON lines, run in each place a command saw's git runner refuses, and print what
//! saw says about the refusal. Used to compare with `main`.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use saw_git::calls::registered_call;
use saw_git::{Context, Folders, Git, Request};
use serde_json::{Value, json};

fn main() -> Result<(), String> {
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let case: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let text = |key: &str| case[key].as_str().unwrap_or_default().to_string();
        let inherited: BTreeMap<String, String> = case["inherited"].as_object().into_iter().flatten()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect();
        let folders = Folders { empty_hooks: PathBuf::from(text("hooks")), neutral: PathBuf::from(text("neutral")) };
        let git = Git::new(folders, saw_platform::env::os_variables_from(&inherited));
        let path = PathBuf::from(text("path"));
        let refused = registered_call(Context::Untrusted, &["checkout".to_string(), "x".to_string()]).and_then(|call| git.run(&Request::new(Some(&path), call)));
        let answer = json!(refused.err().and_then(|error| error.notice()).map(|notice| notice.sentence));
        writeln!(out, "{answer}").map_err(|e| e.to_string())?;
    }
    Ok(())
}
