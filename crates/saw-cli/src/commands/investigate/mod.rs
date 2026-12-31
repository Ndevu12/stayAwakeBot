//! `saw investigate`: the command line it accepts, and the run that collects a compromised
//! account's evidence from GitHub, analyses it offline and writes the reports.

mod collecting;
mod run;

pub use run::run;

use crate::arguments::{Command, Opt};
use crate::commands::shared_options;

/// Give the `investigate` command.
pub fn command() -> Command {
    Command {
        name: "investigate",
        help: Some("investigate a compromised GitHub account and write the incident reports"),
        description: "Copy every repository and push log of the accounts you name from GitHub into an evidence folder, then analyse it on this machine and write the incident reports. With --from, analyse an evidence folder collected before, with no network. saw only reads from GitHub: it sends none of what it finds anywhere.",
        examples: &[
            ("saw investigate --org your-org", "collect, analyse and report on one organization"),
            ("saw investigate --user your-name --org your-org", "two accounts in one investigation"),
            ("saw investigate --repo your-org/web", "investigate only the repositories you suspect first"),
            ("saw investigate --from ./evidence", "analyse collected evidence again, offline"),
        ],
        options: vec![
            Opt::repeated(&["--org"], "org", Some("NAME"), "investigate this GitHub organization (repeatable)"),
            Opt::repeated(&["--user"], "user", Some("NAME"), "investigate this GitHub user (repeatable)"),
            Opt::repeated(&["--repo"], "repo", Some("OWNER/NAME"), "investigate this repository, alone or beside the accounts named (repeatable)"),
            Opt::value(&["--from"], "from", Some("EVIDENCE"), "analyse this evidence folder, offline, in place of collecting").naming_a_path(),
            Opt::value(&["-o", "--output"], "output", Some("OUTPUT"), "the folder to write into (default: a new folder under ~/saw-investigations, or beside the evidence with --from)").naming_a_path(),
            shared_options::config(),
        ],
        ..Command::default()
    }
}
