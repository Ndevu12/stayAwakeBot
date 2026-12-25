//! Read cases as JSON lines and print, for each, the program the PATH lookup finds. A case either
//! gives the files that count as runnable, or the variables to look a real program up with. Used to
//! compare with `main`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::Path;

use saw_platform::env::Environment;
use saw_platform::programs::on_path;

fn main() -> Result<(), String> {
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let case: serde_json::Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let name = case["name"].as_str().unwrap_or_default();
        let found = if let Some(variables) = case["variables"].as_object() {
            let variables: BTreeMap<String, String> =
                variables.iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string())).collect();
            on_path::resolved(Path::new(name), &Environment::from_variables(variables)).ok().map(|found| found.display().to_string())
        } else {
            let runnable: BTreeSet<String> =
                case["runnable"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect();
            on_path::find_program(
                name,
                case["path"].as_str().unwrap_or_default(),
                case["windows"].as_bool() == Some(true),
                case["pathext"].as_str().unwrap_or_default(),
                &|candidate| runnable.contains(candidate),
            )
        };
        writeln!(out, "{}", serde_json::json!({ "found": found })).map_err(|e| e.to_string())?;
    }
    Ok(())
}
