//! Read git requests as JSON lines, each naming its repository and hooks folder as bytes in hex, and
//! print the arguments saw hands git and what git printed, both as bytes in hex. Used to compare with
//! `main`.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use saw_git::calls::registered_call;
use saw_git::{self as git, Context, Folders, Git, Request};

fn context(name: &str) -> Context {
    match name {
        "SAW_OWNED" => Context::SawOwned,
        _ => Context::Untrusted,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Result<Vec<u8>, String> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(text.get(at..at + 2).unwrap_or_default(), 16).map_err(|e| e.to_string())).collect()
}

/// Read a path given as its bytes in hex. Takes the hex. Returns the path.
#[cfg(unix)]
fn path_from_hex(text: &str) -> Result<PathBuf, String> {
    use std::os::unix::ffi::OsStrExt;
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(&unhex(text)?)))
}

/// Read a path given as its bytes in hex. Takes the hex. Returns the path, each byte that is not
/// UTF-8 read as U+FFFD.
#[cfg(not(unix))]
fn path_from_hex(text: &str) -> Result<PathBuf, String> {
    Ok(PathBuf::from(String::from_utf8_lossy(&unhex(text)?).into_owned()))
}

fn main() -> Result<(), String> {
    let inherited: BTreeMap<std::ffi::OsString, std::ffi::OsString> = saw_platform::env::Environment::from_process().os_variables().clone();
    let mut out = io::stdout();
    for line in io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        let case: serde_json::Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
        let text = |key: &str| case[key].as_str().unwrap_or_default().to_string();
        let repo = path_from_hex(&text("repo"))?;
        let folders = Folders { empty_hooks: path_from_hex(&text("hooks"))?, neutral: PathBuf::from(text("neutral")) };
        let handle = Git::new(folders, inherited.clone());
        let args: Vec<String> = case["args"].as_array().into_iter().flatten().filter_map(serde_json::Value::as_str).map(String::from).collect();
        let context = context(&text("context"));
        if context == Context::SawOwned {
            git::own(&repo);
        }
        let prepared = registered_call(context, &args).and_then(|call| {
            let request = Request::new(Some(Path::new(&repo)), call);
            git::prepare(&request, handle.program.as_deref(), &handle.folders, &handle.inherited).map(|invocation| (request, invocation))
        });
        let answer = match prepared {
            Ok((request, invocation)) => {
                let program = std::iter::once(invocation.program.as_os_str());
                let argv: Vec<String> = program.chain(invocation.arguments()).map(|arg| hex(arg.as_encoded_bytes())).collect();
                let stdout = handle.output(&request).ok().map(|bytes| hex(&bytes));
                serde_json::json!({"argv": argv, "stdout": stdout})
            }
            Err(error) => serde_json::json!({"refused": error.to_string()}),
        };
        git::disown(&repo);
        writeln!(out, "{answer}").map_err(|e| e.to_string())?;
    }
    Ok(())
}
