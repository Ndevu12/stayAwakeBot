//! Answers one JSON request a line: moves aside, puts back or removes a staging kit at the paths a
//! request names, under its environment and time, and prints what each step did.

#[cfg(unix)]
mod probe {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::io::{self, BufRead, Write};
    use std::os::unix::ffi::OsStringExt;
    use std::path::{Path, PathBuf};

    use saw_act::hold_aside::{hold, move_aside, put_back, put_back_this};
    use saw_act::remove_kit::remove;
    use saw_cli::commands::harden::kit_rules::KitCheck;
    use saw_platform::env::Environment;
    use saw_platform::files::path_text;
    use saw_platform::host_denial::HostRights;
    use saw_platform::sandbox::stores::Stores;
    use saw_platform::programs::{Finished, RunInvocation};
    use saw_utils::data_value::Value;
    use saw_utils::json::value_writing::dumps;
    use saw_utils::local_time::Now;
    use serde_json::{Value as Json, json};

    fn literal(path: &Path) -> Json {
        json!(dumps(&Value::text(path_text(path))).unwrap_or_default())
    }

    /// Read a path from the hex of its bytes.
    fn path(value: &Json) -> PathBuf {
        let hex = value.as_str().unwrap_or_default();
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).filter_map(|at| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok()).collect();
        PathBuf::from(std::ffi::OsString::from_vec(bytes))
    }

    fn step(step: &Json, now: &Now, rights: &HostRights<'_>, record: &Path) -> Json {
        let at = path(&step["path"]);
        match step["op"].as_str().unwrap_or_default() {
            "move" | "move_and_back" => {
                let Some(held) = hold(&at) else { return json!("not-held") };
                if step["swap"].as_bool() == Some(true) {
                    let _ = std::fs::remove_dir_all(&at).or_else(|_| std::fs::remove_file(&at));
                    let _ = std::fs::create_dir(&at);
                }
                let moved = move_aside(&at, &held, now, rights, record);
                let back = match (&moved.held, step["op"] == "move_and_back") {
                    (Some(aside), true) => json!(put_back_this(&at, aside, &held.seen)),
                    _ => Json::Null,
                };
                json!([moved.held.as_deref().map_or(Json::Null, literal), moved.mismatch, back])
            }
            "arrive" => json!(std::fs::create_dir(&at).is_ok()),
            "put_back" => {
                let keeps = step["keeps"].as_str().unwrap_or_default().to_string();
                let keeps_aside = move |_: &Path| match keeps.as_str() {
                    "yes" => Ok(true),
                    "error" => Err(io::Error::other("cannot tell")),
                    _ => Ok(false),
                };
                json!(put_back(&at, &keeps_aside, record).name())
            }
            _ => {
                let named_for = step["named_for"].as_str().map(|_| path(&step["named_for"]));
                match remove(&at, &path(&step["capture"]), named_for.as_deref(), now, &KitCheck, rights) {
                    Ok(done) => json!([done.removed, done.left.as_deref().map_or(Json::Null, literal), done.mismatch, done.not_recorded.is_some()]),
                    Err(_) => json!({"stopped": true}),
                }
            }
        }
    }

    fn answer(request: &Json) -> Json {
        let variables: BTreeMap<String, String> =
            request["env"].as_object().into_iter().flatten().map(|(key, value)| (key.clone(), value.as_str().unwrap_or_default().to_string())).collect();
        let environment = Environment::from_variables(variables);
        let now = Now { utc_microseconds: i128::from(request["now"].as_i64().unwrap_or_default()), local_offset_seconds: 0 };
        let answers: RefCell<Vec<Json>> = RefCell::new(request["answers"].as_array().cloned().unwrap_or_default().into_iter().rev().collect());
        let asked = RefCell::new(Vec::new());
        let scripted: &RunInvocation<'_> = &|invocation| {
            let command: Vec<String> = std::iter::once(invocation.program.as_os_str()).chain(invocation.arguments()).map(|part| part.to_string_lossy().into_owned()).collect();
            asked.borrow_mut().push(command);
            let answer = answers.borrow_mut().pop().unwrap_or(Json::Null);
            Ok(Finished { code: answer[0].as_i64().map(|code| code as i32), stdout: answer[1].as_str().unwrap_or_default().as_bytes().to_vec(), stderr: Vec::new() })
        };
        let privileged = request["privileged"].as_bool();
        let rights = match privileged {
            Some(privileged) => HostRights { privileged, environment: &environment, run: scripted },
            None => HostRights::of_this_process(&environment),
        };
        let done: Vec<Json> = request["steps"].as_array().into_iter().flatten().map(|each| step(each, &now, &rights, &Stores::new(&environment).held_aside())).collect();
        json!({"steps": done, "asked": asked.into_inner()})
    }

    pub fn main() {
        let mut out = io::stdout().lock();
        for line in io::stdin().lock().lines().map_while(Result::ok) {
            let request: Json = serde_json::from_str(&line).unwrap_or(Json::Null);
            let _ = writeln!(out, "{}", answer(&request));
        }
    }
}

fn main() {
    #[cfg(unix)]
    probe::main();
}
