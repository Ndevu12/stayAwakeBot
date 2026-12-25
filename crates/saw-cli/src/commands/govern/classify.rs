//! `saw govern classify`: the command line it accepts, and its answer for one command or, with
//! `--serve`, for each request line until the requests end.

use std::collections::HashMap;
use std::io::{self, BufRead, Write};

use saw_domains::govern::classify::classify;
use saw_domains::govern::classify_document::{document, reason_only, written};
use saw_domains::govern::classify_requests::answered;

use crate::arguments::{Command, Count, Exclusive, Opt, Parsed, Positional};

const CLEAN: u8 = 0;
const INCOMPLETE: u8 = 2;
const DID_NOT_RUN: u8 = 4;
const SERVE_TAKES_NO_COMMAND: &str = "--serve takes no --repo and no arguments: each request on stdin names them";

/// Answer a `saw govern classify` command line: one command's document on the output stream, or
/// with `--serve` one answer line for each request line until the requests end.
pub fn run(parsed: &Parsed, environment: Result<&HashMap<String, String>, &String>, requests: &mut dyn BufRead, out: &mut dyn Write) -> io::Result<u8> {
    let args = operator_args(parsed.list("args"));
    if parsed.flag("serve") {
        if parsed.text("repo").is_some() || !args.is_empty() {
            writeln!(out, "{}", written(&reason_only(SERVE_TAKES_NO_COMMAND)))?;
            return Ok(DID_NOT_RUN);
        }
        let mut line = Vec::new();
        while requests.read_until(b'\n', &mut line)? > 0 {
            writeln!(out, "{}", answered(&line))?;
            out.flush()?;
            line.clear();
        }
        return Ok(CLEAN);
    }
    let environment = match environment {
        Ok(environment) => environment,
        Err(why) => {
            writeln!(out, "{}", written(&reason_only(why)))?;
            return Ok(DID_NOT_RUN);
        }
    };
    let tool = parsed.text("tool").unwrap_or("git");
    let answer = classify(parsed.text("repo").unwrap_or("."), tool, args, environment);
    let code = if answer.readable { CLEAN } else { INCOMPLETE };
    writeln!(out, "{}", written(&document(&answer)))?;
    Ok(code)
}

/// Drop the leading `--` that separates the command's arguments.
fn operator_args(raw: &[String]) -> &[String] {
    match raw.first() {
        Some(first) if first == "--" => &raw[1..],
        _ => raw,
    }
}


/// Return the `govern classify` command.
pub fn command() -> Command {
    Command {
        name: "classify",
        help: Some("say how saw reads a git or gh command line"),
        description: "Read a git or gh command line the way the program does and say whether it could be read, its subcommand after aliases, the folder it acts on, and whether saw checks it before it runs, as saw's git stand-in decides. An unreadable command line answers readable: false with the reason, and is checked. With --serve, saw reads one JSON request per line on stdin, each with tool, repo, argv and environment, and writes each answer on one line, until stdin ends.",
        examples: &[
            ("saw govern classify --json --tool git --repo . -- pull", "ask about a pull"),
            ("saw govern classify --serve", "answer stdin lines"),
        ],
        options: vec![
            Opt::flag(&["--json"], "json", "machine-readable output"),
            Opt::value(&["--repo"], "repo", None, "the folder the command runs in (default: .)"),
            Opt::value(&["--tool"], "tool", None, "which tool the command is").choosing(&["gh", "git"]),
            Opt::flag(&["--serve"], "serve", "answer one JSON request per line on stdin until it ends"),
        ],
        positionals: vec![Positional::new("args", Count::Rest).explained("the command's arguments, after --")],
        exclusive: vec![Exclusive { dests: &["tool", "serve"], required: true }],
        ..Command::default()
    }
}
