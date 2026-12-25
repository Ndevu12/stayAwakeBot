//! `saw guard drift`: the command line it accepts.

use crate::arguments::{Command, Count, Opt, Positional};
use crate::commands::shared_options;

/// Return the `guard drift` command.
pub fn command() -> Command {
    Command {
        name: "drift",
        help: Some("report gate pin drift across repos (files/closes a tracking issue each)"),
        description: "Out-of-band pin-drift backstop for the CI gate: read each repo's pinned `Ndevu12/SAW_GUARD@<sha>`, compare it to the gate's latest release, and open ONE de-duplicated tracking issue when it has fallen behind — closing it again automatically once the pin catches up. Same target model as `saw guard check`: LOCAL by default (discovers git repos; omit targets for the current repo), --remote (or --user/--org) sweeps GitHub repos. Reports drift as an issue, never a build failure; the run fails only when it could not check a repo or open, update or close its issue. `saw guard setup`'s scheduled pin-drift job runs this.",
        examples: &[
            ("saw guard drift", "file or close the tracking issue"),
            ("saw guard drift --org your-org", "sweep an org (implies --remote)"),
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
            Opt::flag(&["--json"], "json", "print each repository's result as JSON"),
            shared_options::jobs_option("check up to N repositories concurrently (a multi-repo sweep). Default AUTO: one repo runs sequentially, several use one worker per CPU core. Pass a number to cap it, `-j 1` to force sequential, or `auto`."),
        ],
        positionals: vec![Positional::new("targets", Count::AnyNumber).naming_paths().shown_as("TARGETS").explained("local repo/dir paths — or, with --remote, owner/repo slugs. Omit to check configured targets or the current repo.")],
        ..Command::default()
    }
}
