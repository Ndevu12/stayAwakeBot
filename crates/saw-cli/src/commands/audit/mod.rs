//! `saw audit`: the command line it accepts, and its run.

mod run;
mod this_system;

pub(crate) use run::host_policy;

use crate::arguments::{Command, Opt};
use crate::commands::shared_options;

pub use run::{run, AuditRun};
pub use this_system::audited_into;

/// Return the `audit` command.
pub fn command() -> Command {
    Command {
        name: "audit",
        aliases: &["au"],
        help: Some("hygiene + branch-protection audit"),
        description: "Audit this machine's security posture, and optionally a repository's branch protection. Read-only. Every run ends with a rotation-safety verdict: rotating a credential is safe only once no persistence is found and the whole start-up surface was read.",
        examples: &[
            ("saw audit", "ends with the rotation-safety verdict"),
            ("saw audit --json", "the same verdict, for a program to read"),
            ("saw audit --verify", "content-scan what a weak signal names"),
            ("saw audit --repo your-org/repo -f", "also gate on branch protection"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::value(&["--repo"], "repo", Some("OWNER/NAME"), "also audit this repo's branch protection (needs a token)"),
            Opt::value(&["-b", "--branch"], "branch", None, "branch to check protection for (default: main)").defaulting_to("main"),
            Opt::flag(&["-f", "--fail", "--fail-on-issues"], "fail", "exit non-zero if any warning-level issue is found, if your git credential file could not be read, or if --repo could not check whether the branch requires the worm gate"),
            Opt::flag(&["--verify"], "verify_artifacts", "also read the files a finding points to, to confirm it (slower)"),
            Opt::flag(&["--json"], "json", "machine-readable output"),
            shared_options::progress(),
        ],
        ..Command::default()
    }
}
