//! `saw govern classify`: the command line it accepts.

use crate::arguments::{Command, Count, Exclusive, Opt, Positional};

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
