//! Read cases as JSON lines and print, for each, the help of a command at a terminal width. Used
//! to compare with `main`.

use std::io::{self, BufRead, Write};

use saw_cli::commands;
use saw_present::command_line::help;

fn main() -> Result<(), String> {
    let root = commands::root();
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let case: serde_json::Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let name = case["command"].as_str().unwrap_or_default();
        let columns = case["columns"].as_u64().and_then(|n| usize::try_from(n).ok()).unwrap_or(80);
        let command = root.subcommands.iter().find(|sub| sub.name == name).ok_or("unknown command")?;
        let text = help::render(command, &format!("saw {name}"), columns);
        writeln!(out, "{}", serde_json::json!({ "help": text })).map_err(|e| e.to_string())?;
    }
    Ok(())
}
