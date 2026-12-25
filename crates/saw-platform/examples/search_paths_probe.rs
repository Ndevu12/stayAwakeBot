//! Read cases as JSON lines and print, for each, what taking the working folder out of PATH,
//! PYTHONPATH and Python's folder settings removes and the variables left. Used to compare with
//! `main`.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use saw_platform::env::Environment;
use saw_platform::search_paths::{self, SearchRules};

fn main() -> Result<(), String> {
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let case: serde_json::Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let mut variables: BTreeMap<String, String> = case["variables"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
            .collect();
        let rules = SearchRules {
            working_folder: case["working"].as_str().map(PathBuf::from),
            home: Environment::from_variables(variables.clone()).home(),
            windows: case["windows"].as_bool() == Some(true),
        };
        let keep = case["keep"].as_str();
        let path = search_paths::path_off_the_working_directory(&mut variables, &rules);
        let import_path = search_paths::import_path_off_the_working_directory(&mut variables, &rules, keep);
        let settings: serde_json::Map<String, serde_json::Value> = search_paths::interpreter_folder_settings_off_the_working_directory(&mut variables, &rules)
            .into_iter()
            .map(|(name, value)| (name, value.into()))
            .collect();
        let answer = serde_json::json!({"path": path, "python_path": import_path, "settings": settings, "variables": variables});
        writeln!(out, "{answer}").map_err(|e| e.to_string())?;
    }
    Ok(())
}
