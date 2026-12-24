//! `saw fix`: the command line it accepts, and the run that prepares each repository's fix.

mod amend;
mod amend_reads;
mod choices_made;
mod json_question_shapes;
pub mod kit;
pub mod json_questions;
mod pull_request;
mod pull_request_text;
pub mod question_render;
mod remote;
mod review_text;
mod run;
mod services;
mod supplied_file;
pub mod terminal_questions;

pub use remote::{RemoteFixWorkers, fix_remote};
pub use run::{FixRun, run};
pub use services::WorkerSource;
pub use pull_request::{repository_token, submitted};
pub(crate) use pull_request::{github_sign_in_lines, open_fix_pull_requests_check};
pub(crate) use services::{ErrorLines, planned_repositories};

use crate::arguments::{Command, Count, Opt, Positional};
use crate::commands::shared_options;

/// Return the `fix` command.
pub fn command() -> Command {
    Command {
        name: "fix",
        help: Some("clear each infected checkout and prepare its cleanup branch (--pr to open a PR)"),
        description: "Clean up detected worm findings. By default the fix is PREPARED on a local `security/auto-clean` branch and nothing is published — no push, no PR, no network. On a confirmed infection saw also clears the checkout you are standing in: the files it confirms, the installed tree, the generated build outputs and the lockfile. What your working tree held and had not committed is recorded on a local `saw/uncommitted-…` branch that is never pushed. Heuristic-only findings are disclosed for review, never auto-touched. `saw fix amend` replaces past commits that still carry the payload and force-updates each branch they sat on. The replaced commit keeps its original message. It does not open a pull request and it does not take `--branch`. If a remote branch cannot be read, nothing is force-updated. Bare `saw fix` publishes nothing. `saw discard` is the inverse of the branch/PR path.",
        examples: &[
            ("saw fix", "prepare a branch per infected local repo"),
            ("saw fix .", "just this repo; review the diff, then push"),
            ("saw fix --pr", "also push + open/update one rolling PR"),
            ("saw fix --remote", "sweep the configured GitHub targets"),
            ("saw fix --branch develop", "fix a branch other than the default"),
            ("saw fix amend", "rewrite only the repo you are in"),
            ("saw fix amend -r your-org/repo", "only that GitHub repo"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::repeated(&["-p", "--path"], "extra_paths", Some("PATH"), "additional target (repeatable)").naming_a_path(),
            Opt::value(&["-c", "--config"], "config", None, "config file (default: config/security.yml when present)").naming_a_path(),
            Opt::flag(&["--pr", "--open-pr"], "pr", "also push the branch and open/update one rolling PR per repo"),
            Opt::flag(&["--json"], "json", "print what each repository's fix did as JSON"),
            shared_options::progress(),
            shared_options::ask(),
            Opt::flag(&["-r", "--remote"], "remote", "sweep GitHub repos (clone → fix → PR): ad-hoc --user/--org/owner-repo, else configured targets, else your own repos"),
            Opt::repeated(&["--user"], "user", Some("USER"), "fix this GitHub user's repos (repeatable; implies --remote)"),
            Opt::repeated(&["--org"], "org", Some("ORG"), "fix this GitHub org's repos (repeatable; implies --remote)"),
            shared_options::jobs_option("fix up to N repositories concurrently (a multi-repo sweep). Default AUTO: one repo runs sequentially, several use one worker per CPU core. Pass a number to cap it, `-j 1` to force sequential, or `auto`. Each repo keeps its own branch/worktree/token, so concurrency never crosses repos."),
            Opt::repeated(&["--branch"], "branch", Some("BRANCH"), "fix this branch instead of the repository default (repeatable). Deleting branches is not something `saw` does — remove any you no longer want on GitHub."),
            Opt::flag(&["--remove-foreign"], "remove_foreign", "deprecated and ignored: `amend` removes a confirmed wholly-foreign file from history by default"),
        ],
        positionals: vec![Positional::new("paths", Count::AnyNumber).naming_paths().shown_as("TARGETS").explained("local repo/dir paths — or, with --remote, owner/repo slugs. Omit to fix configured targets, else every repository under your home folder; `.` is the folder you are in.")],
        ..Command::default()
    }
}
