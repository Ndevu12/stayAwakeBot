//! `saw guard setup`: the command line it accepts.

use crate::arguments::{Command, Count, Opt, Positional};
use crate::commands::shared_options;

/// Return the `guard setup` command.
pub fn command() -> Command {
    Command {
        name: "setup",
        help: Some("install or update the CI gate across repos: write locally, or --pr / --remote"),
        description: "Resolve the gate's latest release to a commit SHA, then install the gate workflow (or surgically bump an existing pin — found by its action reference, not filename) across the resolved repos. LOCAL by default (discovers git repos; writes into each working tree for you to review + commit + PR, or --pr to open one PR each); --remote (or --user/--org) clones each GitHub repo and opens a PR. Never pushes to the default branch.",
        examples: &[
            ("saw guard setup", "write it into the working tree to review"),
            ("saw guard setup --pr", "open a rolling install/bump PR"),
            ("saw guard setup --dry-run", "preview the change, write nothing"),
            ("saw guard setup --user your-user", "clone a user's repos, open a gate PR"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::repeated(&["-p", "--path"], "extra_paths", Some("PATH"), "additional target (repeatable)").naming_a_path(),
            Opt::value(&["-c", "--config"], "config", None, "config file (default: config/security.yml when present)").naming_a_path(),
            Opt::flag(&["--pr", "--open-pr"], "pr", "open/update a rolling PR per repo instead of writing to the working tree"),
            Opt::flag(&["-r", "--remote"], "remote", "set up GitHub repos (clone → PR): ad-hoc --user/--org/owner-repo, else configured targets, else your own repos"),
            Opt::repeated(&["--user"], "user", Some("USER"), "set up this GitHub user's repos (repeatable; implies --remote)"),
            Opt::repeated(&["--org"], "org", Some("ORG"), "set up this GitHub org's repos (repeatable; implies --remote)"),
            Opt::value(&["--ref"], "ref", Some("SHA|TAG"), "pin this gate ref explicitly (offline/deterministic); default: latest release"),
            Opt::repeated(&["-b", "--branch"], "branch", None, "branch to target (default: auto-detect); repeat it, as `-b dev -b main`, to scan pushes to each, with the pull request opened against the first").no_list_unless_given(),
            Opt::flag(&["--dry-run"], "dry_run", "preview the change without writing anything"),
            shared_options::jobs_option("set up up to N repositories concurrently (a multi-repo sweep). Default AUTO: one repo runs sequentially, several use one worker per CPU core. Each repo works in its own clone/worktree. Pass a number to cap it, `-j 1` to force sequential, or `auto`."),
        ],
        positionals: vec![Positional::new("targets", Count::AnyNumber).naming_paths().shown_as("TARGETS").explained("local repo/dir paths — or, with --remote, owner/repo slugs. Omit to set up configured targets or the current repo.")],
        ..Command::default()
    }
}
