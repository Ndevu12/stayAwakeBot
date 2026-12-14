//! Answer, for each JSON request on standard input, how many workers a sweep uses, the CPUs this
//! process may use, or the whole CPUs a cgroup folder's quota allows. Used to compare with `main`.

use std::io::{self, BufRead, Write};
use std::path::Path;

use saw_platform::workers::{allowed_cpus, cgroup_cpu_quota, cpu_budget, jobs_within};
use serde_json::{Value, json};

fn answer(request: &Value) -> Result<Value, String> {
    Ok(match request["op"].as_str().ok_or("op")? {
        "jobs" => {
            let count = usize::try_from(request["count"].as_u64().ok_or("count")?).map_err(|error| error.to_string())?;
            let budget = usize::try_from(request["budget"].as_u64().ok_or("budget")?).map_err(|error| error.to_string())?;
            json!(jobs_within(request["requested"].as_i64(), count, || budget))
        }
        "cgroup" => json!(cgroup_cpu_quota(Path::new(request["root"].as_str().ok_or("root")?))),
        "allowed" => json!([allowed_cpus(), cpu_budget()]),
        other => return Err(format!("unknown op {other}")),
    })
}

fn main() -> Result<(), String> {
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        writeln!(out, "{}", answer(&request)?).map_err(|e| e.to_string())?;
    }
    Ok(())
}
