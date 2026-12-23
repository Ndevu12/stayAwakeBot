//! Read command lines as JSON lines and print, for each, what the parser makes of it. Used to
//! compare with `main`. Prints help 100 columns wide.

use std::io::{self, BufRead, Write};

use saw_cli::arguments::{self, Outcome, Value};
use saw_cli::commands;
use saw_present::command_line::help;
use serde_json::{json, Map};

const HELP_COLUMNS: usize = 100;

fn value_json(value: &Value) -> serde_json::Value {
    match value {
        Value::Missing => serde_json::Value::Null,
        Value::Flag(given) => json!(given),
        Value::Text(text) => json!(text),
        Value::Whole(count) => count.to_i64().map_or_else(|| json!(count.decimal_text()), |fits| json!(fits)),
        Value::Number(number) if number.is_finite() => json!(number),
        Value::Number(number) => json!(number.to_string()),
        Value::List(words) => json!(words),
        Value::Path(named) => json!(named.to_string_lossy()),
        Value::Paths(named) => json!(named.iter().map(|path| path.with_surrogates_replaced()).collect::<Vec<_>>()),
    }
}

fn main() -> Result<(), String> {
    let root = commands::root();
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let argv: Vec<String> = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let answer = match arguments::parse(&root, &argv) {
            Ok(Outcome::Run(parsed)) => {
                let values: Map<String, serde_json::Value> = parsed.values.iter().map(|(k, v)| (k.clone(), value_json(v))).collect();
                json!({"outcome": "run", "values": values})
            }
            Ok(Outcome::Help(path)) => {
                let (command, prog) = commands::command_at(&root, &path);
                json!({"outcome": "help", "help": help::render(&command, &prog, HELP_COLUMNS)})
            }
            Ok(Outcome::Version) => json!({"outcome": "version"}),
            Err(refused) => json!({"outcome": "error", "prog": refused.prog, "message": refused.message}),
        };
        writeln!(out, "{answer}").map_err(|e| e.to_string())?;
    }
    Ok(())
}
