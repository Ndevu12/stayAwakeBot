//! `saw discard`: the command line it accepts, and the run that deletes each repository's fix branches, local or on GitHub.

mod remote;
mod run;
mod services;

pub use remote::discard_remote;
pub use run::run;
pub use services::pull_request_outcome;
pub(crate) use services::branch_outcome;

use crate::arguments::{Command, Count, Opt, Positional};
use crate::commands::shared_options;

/// Return the `discard` command.
pub fn command() -> Command {
    Command {
        name: "discard",
        help: Some("undo `saw fix`: delete the auto-clean branch and/or close its PR"),
        description: "Remove what `saw fix` produced. It only ever touches the auto-generated `security/auto-clean` branch and its PR, never a real branch, so it cannot take your own work with it. At least one of --branch / --pr is required.",
        examples: &[
            ("saw discard --branch", "delete the branch, local + remote"),
            ("saw discard --pr", "close the PRs, keep the branches"),
            ("saw discard --branch --remote", "…across the GitHub targets"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::repeated(&["-p", "--path"], "extra_paths", Some("PATH"), "additional target (repeatable)").naming_a_path(),
            Opt::value(&["-c", "--config"], "config", None, "config file (default: config/security.yml when present)").naming_a_path(),
            Opt::flag(&["-br", "--branch"], "branch", "delete the security/auto-clean branch locally and on its remote (git only)"),
            Opt::flag(&["--pr", "--close-pr"], "pr", "close the open security/auto-clean PR (leaves the branch)"),
            Opt::flag(&["-r", "--remote"], "remote", "sweep GitHub repos: ad-hoc --user/--org/owner-repo, else configured targets, else your own repos"),
            Opt::repeated(&["--user"], "user", Some("USER"), "act on this GitHub user's repos (repeatable; implies --remote)"),
            Opt::repeated(&["--org"], "org", Some("ORG"), "act on this GitHub org's repos (repeatable; implies --remote)"),
        ],
        positionals: vec![Positional::new("paths", Count::AnyNumber).naming_paths().shown_as("TARGETS").explained("local repo/dir paths — or, with --remote, owner/repo slugs. Omit to act on configured targets or the current repo.")],
        ..Command::default()
    }
}
