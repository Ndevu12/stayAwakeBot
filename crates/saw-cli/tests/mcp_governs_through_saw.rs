//! Tests for `saw mcp`'s governed update: it asks saw's engine to prepare the update in a holding
//! folder of its own, applies it once prepare scanned it, and names the scan's verdict.
#![cfg(unix)]

use std::ffi::OsString;
use std::fs;
use std::io::Write;

use serde_json::Value;

use saw_cli::arguments::Parsed;
use saw_cli::mcp::{serve, McpRun};
use saw_platform::sandbox::Isolated;

/// Answer each `saw govern` line the way a saw that logs it and prints this answer to prepare does.
fn saw_answering(isolated: &Isolated, prepared: &'static str) -> impl Fn(&[OsString]) -> Vec<u8> + use<> {
    let log = isolated.root().join("asked.log");
    move |line: &[OsString]| {
        let words: Vec<String> = line.iter().map(|word| word.to_string_lossy().into_owned()).collect();
        let mut asked = fs::OpenOptions::new().create(true).append(true).open(&log).unwrap();
        writeln!(asked, "{}", words.join(" ")).unwrap();
        match words.get(1).map(String::as_str) {
            Some("prepare") => prepared.as_bytes().to_vec(),
            Some("apply") => br#"{"applied":true}"#.to_vec(),
            _ => Vec::new(),
        }
    }
}

/// Ask `saw mcp` for a governed `git pull --rebase`, giving the answer's texts and its error mark.
fn governed(isolated: &Isolated, govern: &dyn Fn(&[OsString]) -> Vec<u8>) -> (Vec<String>, bool) {
    let no_command = |_: &Parsed, _: &mut dyn Write| panic!("no scan or audit was asked for");
    let needs = McpRun { scan: &no_command, audit: &no_command, govern, environment: isolated.sandbox().env(), release: "1.2.3" };
    let request = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"saw_govern_update","arguments":{"repo":"/work/repo","tool":"git","args":["pull","--rebase"]}}}"#;
    let mut output = Vec::new();
    serve(&needs, &mut format!("{request}\n").as_bytes(), &mut output).unwrap();
    let reply: Value = serde_json::from_slice(&output).unwrap();
    let texts = reply["result"]["content"].as_array().unwrap().iter().map(|part| part["text"].as_str().unwrap().to_string()).collect();
    (texts, reply["result"]["isError"].as_bool().unwrap())
}

fn asked(isolated: &Isolated) -> Vec<String> {
    fs::read_to_string(isolated.root().join("asked.log")).unwrap_or_default().lines().map(|line| line.trim_end().to_string()).collect()
}

#[test]
fn a_scanned_update_is_applied_and_named_by_its_verdict() {
    let isolated = Isolated::new("mcp-govern-scanned").unwrap();
    let saw = saw_answering(&isolated, r#"{"schema_version":1,"scan":{"schema_version":1,"any_residue":true}}"#);
    let (texts, is_error) = governed(&isolated, &saw);
    assert_eq!(texts, vec!["residue".to_string(), r#"{"any_residue":true,"schema_version":1}"#.to_string(), "saw 1.2.3".to_string()]);
    assert!(!is_error);
    let lines = asked(&isolated);
    let holding = lines[0].split(" --into ").nth(1).unwrap().split(' ').next().unwrap().to_string();
    assert_eq!(lines, vec![
        format!("govern prepare --json --repo /work/repo --into {holding} --tool git -- pull --rebase"),
        format!("govern apply --json --repo /work/repo --into {holding}"),
    ]);
}

#[test]
fn an_update_prepare_did_not_scan_is_not_verified_and_not_applied() {
    let isolated = Isolated::new("mcp-govern-unscanned").unwrap();
    let saw = saw_answering(&isolated, r#"{"schema_version":1,"reason":"the folder is not a repository"}"#);
    assert_eq!(governed(&isolated, &saw), (vec!["not verified".to_string(), "saw 1.2.3".to_string()], true));
    assert_eq!(asked(&isolated).len(), 1);
}

#[test]
fn an_update_saw_gives_no_document_for_is_not_verified_and_not_applied() {
    let isolated = Isolated::new("mcp-govern-no-document").unwrap();
    let saw = saw_answering(&isolated, "");
    assert_eq!(governed(&isolated, &saw), (vec!["not verified".to_string(), "saw 1.2.3".to_string()], true));
    assert_eq!(asked(&isolated).len(), 1);
}
