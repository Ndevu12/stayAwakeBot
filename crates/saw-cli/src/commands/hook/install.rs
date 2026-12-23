//! `saw hook install`: the command line it accepts.

use crate::arguments::{Command, Count, Opt, Positional};
use crate::commands::shared_options;

/// Return the `hook install` command.
pub fn command() -> Command {
    Command {
        name: "install",
        help: Some("install saw's git hooks (new clones and your existing repos)"),
        description: "Give saw's git hooks to every repository you clone or create from now on, and to the ones you already have: those you name, your configured local targets, or the repository you run it in. The hooks scan what lands (a clone, pull, branch switch or rebase) and warn before you run it, and check a push before it leaves. Your own hooks keep running. It works offline.",
        examples: &[
            ("saw hook install", "scan every future clone and pull"),
            ("saw hook install -c ~/security.yml", "scan them against your allowlist"),
            ("saw hook install ~/code", "hooks for every repo under ~/code"),
            ("saw hook install --json", "the same result, for a program to read"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::value(&["-c", "--config"], "config", None, "your config, whose allowlist the hooks scan with; a repository's own config is never read").naming_a_path(),
            Opt::flag(&["--json"], "json", "machine-readable output"),
        ],
        positionals: vec![Positional::new("paths", Count::AnyNumber).naming_paths().shown_as("PATH").explained("existing repositories, directories or globs to add the hooks to (default: your configured local targets, else the repo you are in)")],
        ..Command::default()
    }
}
