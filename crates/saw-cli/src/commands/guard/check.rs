//! `saw guard check`: the command line it accepts.

use crate::arguments::{Command, Count, Opt, Positional};
use crate::commands::shared_options;

/// Return the `guard check` command.
pub fn command() -> Command {
    Command {
        name: "check",
        help: Some("check the worm gate across repos: present, SHA-pinned, fresh, and required"),
        description: "Detect the worm gate (the `Ndevu12/SAW_GUARD` action, a local scan action, or a direct `saw` step), grade its pin (a commit SHA is best), report whether it is behind the latest release, and — for a remote repo — whether branch protection requires it. LOCAL by default (discovers git repos under the given paths / the current repo); --remote (or --user/--org) sweeps GitHub repos. Read-only.",
        examples: &[
            ("saw guard check", "the current repo"),
            ("saw guard check .", "every git repo below the cwd"),
            ("saw guard check --repo your-org/repo -f", "gate CI on a remote repo"),
            ("saw guard check --user your-user -f", "gate CI on all of a user's repos"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::repeated(&["-p", "--path"], "extra_paths", Some("PATH"), "additional target (repeatable)").naming_a_path(),
            Opt::value(&["-c", "--config"], "config", None, "config file (default: config/security.yml when present)").naming_a_path(),
            Opt::flag(&["-r", "--remote"], "remote", "check GitHub repos instead of local: ad-hoc --user/--org/owner-repo, else configured targets, else your own repos"),
            Opt::repeated(&["--user"], "user", Some("USER"), "check this GitHub user's repos (repeatable; implies --remote)"),
            Opt::repeated(&["--org"], "org", Some("ORG"), "check this GitHub org's repos (repeatable; implies --remote)"),
            Opt::value(&["--repo"], "repo", Some("OWNER/NAME"), "shorthand for a single remote repo (same as `--remote owner/name`)"),
            Opt::value(&["-b", "--branch"], "branch", None, "branch whose protection must require the gate (default: main)").defaulting_to("main"),
            Opt::flag(&["-f", "--fail"], "fail", "exit non-zero when ANY gate is absent, unpinned, stale, not required, or could not be read in full or compared with the latest release"),
            shared_options::jobs_option("check up to N repositories concurrently (a multi-repo sweep). Default AUTO: one repo runs sequentially, several use one worker per CPU core. Pass a number to cap it, `-j 1` to force sequential, or `auto`."),
        ],
        positionals: vec![Positional::new("targets", Count::AnyNumber).naming_paths().shown_as("TARGETS").explained("local repo/dir paths — or, with --remote, owner/repo slugs. Omit to check configured targets or the current repo.")],
        ..Command::default()
    }
}
