//! Tests for `saw mcp`: every recorded request that no scan, audit or update answers gets the reply
//! recorded for it, in order, and none of them starts a command.

use std::cell::Cell;
use std::io::Write;

use saw_cli::arguments::Parsed;
use saw_cli::mcp::{serve, McpRun};
use saw_platform::sandbox::Isolated;

const RECORDED: &str = include_str!("../../../src/stayawake/bots/mcp/session/tests/recorded_replies.txt");

/// Read each recorded request with the replies recorded after it.
fn exchanges() -> Vec<(&'static str, Vec<&'static str>)> {
    let mut exchanges: Vec<(&str, Vec<&str>)> = Vec::new();
    for line in RECORDED.lines() {
        if let Some(request) = line.strip_prefix("> ") {
            exchanges.push((request, Vec::new()));
        } else if let Some(reply) = line.strip_prefix("< ") {
            exchanges.last_mut().expect("a reply follows a request").1.push(reply);
        }
    }
    exchanges
}

/// Send lines to `saw mcp` with commands that count their runs, giving the reply lines.
fn replies_to(isolated: &Isolated, lines: &[&str], runs: &Cell<u32>) -> Vec<String> {
    let counted = |_: &Parsed, _: &mut dyn Write| {
        runs.set(runs.get() + 1);
        0
    };
    let needs = McpRun { scan: &counted, audit: &counted, govern: &|_: &[std::ffi::OsString]| Vec::new(), environment: isolated.sandbox().env(), release: "9.9.9" };
    let input: String = lines.iter().map(|line| format!("{line}\n")).collect();
    let mut output = Vec::new();
    serve(&needs, &mut input.as_bytes(), &mut output).expect("the input ends");
    String::from_utf8(output).expect("replies are text").lines().map(String::from).collect()
}

#[test]
fn every_request_no_command_answers_gets_its_recorded_reply() {
    let isolated = Isolated::new("mcp-recorded").unwrap();
    let kept: Vec<_> = exchanges().into_iter().filter(|(_, replies)| !replies.iter().any(|reply| reply.contains("9.9.9"))).collect();
    let requests: Vec<&str> = kept.iter().map(|(request, _)| *request).collect();
    let expected: Vec<String> = kept.iter().flat_map(|(_, replies)| replies.iter().map(|reply| reply.to_string())).collect();
    let runs = Cell::new(0);
    let replies = replies_to(&isolated, &requests, &runs);
    assert_eq!(replies.len(), expected.len());
    for (index, (reply, recorded)) in replies.iter().zip(&expected).enumerate() {
        assert_eq!(reply, recorded, "reply {index}");
    }
    assert_eq!(runs.get(), 0);
}

#[test]
fn the_greeting_names_the_newest_protocol_for_one_saw_does_not_know() {
    let isolated = Isolated::new("mcp-greeting").unwrap();
    let asked = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2099-01-01","capabilities":{},"clientInfo":{"name":"e","version":"1"}}}"#;
    let replies = replies_to(&isolated, &[asked], &Cell::new(0));
    assert!(replies[0].starts_with(r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"saw","version":"1"},"instructions":"Ask the person"#));
}

#[test]
fn a_blank_line_and_a_notification_get_no_reply() {
    let isolated = Isolated::new("mcp-silent").unwrap();
    let replies = replies_to(&isolated, &["", r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#], &Cell::new(0));
    assert_eq!(replies, vec![r#"{"jsonrpc":"2.0","id":2,"result":{}}"#.to_string()]);
}
