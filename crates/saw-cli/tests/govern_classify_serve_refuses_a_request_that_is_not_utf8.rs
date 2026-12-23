#![cfg(unix)]
//! `saw govern classify --serve` refuses a request line that is not UTF-8 as not JSON, never answers
//! it about another folder, and goes on with the next line.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use saw_platform::sandbox::Isolated;
use serde_json::Value;

const SAW: &str = env!("CARGO_BIN_EXE_saw");
const NOT_UTF8: &str = "the request is not JSON: 'utf-8' codec can't decode byte 0xe9";

/// Write a request line naming a folder, a `-C` folder and a `GIT_DIR`, each as raw bytes.
fn request(repo: &[u8], change_to: &[u8], git_dir: &[u8]) -> Vec<u8> {
    let mut line = b"{\"tool\": \"git\", \"repo\": \"".to_vec();
    line.extend_from_slice(repo);
    line.extend_from_slice(b"\", \"argv\": [\"-C\", \"");
    line.extend_from_slice(change_to);
    line.extend_from_slice(b"\", \"status\"], \"environment\": {\"PATH\": \"/usr/bin:/bin\"");
    if !git_dir.is_empty() {
        line.extend_from_slice(b", \"GIT_DIR\": \"");
        line.extend_from_slice(git_dir);
        line.extend_from_slice(b"\"");
    }
    line.extend_from_slice(b"}}\n");
    line
}

/// Send request lines to `saw govern classify --serve` and give each answer.
fn served(isolated: &Isolated, lines: &[Vec<u8>]) -> Vec<Value> {
    let mut serving = Command::new(SAW)
        .args(["govern", "classify", "--serve"])
        .env_clear()
        .envs(isolated.sandbox().env().os_variables().iter())
        .current_dir(isolated.root())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    serving.stdin.take().unwrap().write_all(&lines.concat()).unwrap();
    let done = serving.wait_with_output().unwrap();
    let answers = String::from_utf8(done.stdout).unwrap();
    answers.lines().map(|answer| serde_json::from_str(answer).unwrap()).collect()
}

/// Require that a request that is not UTF-8 is refused and names no folder.
fn refused(answer: &Value, case: &str) {
    let reason = answer["reason"].as_str().unwrap_or_default();
    assert!(reason.starts_with(NOT_UTF8), "{case} was not refused as not JSON: {answer}");
    assert!(answer.get("folder").is_none() && answer.get("run_with").is_none(), "{case} was answered about a folder: {answer}");
}

fn bytes(path: &Path) -> Vec<u8> {
    path.display().to_string().into_bytes()
}

#[test]
fn a_request_that_is_not_utf8_is_refused_and_the_next_one_answered() {
    let isolated = Isolated::new("classify-serve-raw-bytes").unwrap();
    let root = bytes(isolated.root());
    let raw_name = [&root[..], b"/caf\xe9"].concat();
    let look_alike = isolated.root().join("caf\u{fffd}");
    let good = request(&bytes(&look_alike), b".", b"");
    let raw = [
        ("a folder", request(&raw_name, b".", b"")),
        ("a -C folder", request(&root, b"caf\xe9", b"")),
        ("a GIT_DIR", request(&root, b".", &raw_name)),
    ];
    for look_alike_exists in [false, true] {
        if look_alike_exists {
            fs::create_dir(&look_alike).unwrap();
        }
        let lines: Vec<Vec<u8>> = raw.iter().map(|(_, line)| line.clone()).chain([good.clone()]).collect();
        let answers = served(&isolated, &lines);
        assert_eq!(answers.len(), lines.len(), "one answer for each line: {answers:?}");
        for ((case, _), answer) in raw.iter().zip(&answers) {
            refused(answer, &format!("{case}, the look-alike folder there: {look_alike_exists}"));
        }
        let last = &answers[raw.len()];
        assert_eq!(last["readable"], Value::Bool(true), "the line after a refused one: {last}");
        assert_eq!(last["folder"].as_str(), Some(look_alike.display().to_string().as_str()), "{last}");
    }
}
