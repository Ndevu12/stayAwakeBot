//! `saw hook status`: reports whether scan-on-clone is in place and what would stop it, in text and
//! in the `hook-status` document for `--json`.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use saw_domains::hook_posture::{posture, HookAccount, Posture};
use saw_git::blob_copies::top_level;
use saw_git::repository_queries::RepositoryQueries;
use saw_git::{Folders, Git};
use saw_model::documents::hook_status::{HookProblem, HookStatusDocument};
use saw_platform::env::Environment;
use saw_platform::sandbox::scratch::Scratch;
use saw_platform::sandbox::Sandbox;
use saw_ui::paint::paint;
use saw_ui::palette::severity_colour;
use saw_utils::json::writing::{to_string, Style};

use super::run_event::folder_named;
use crate::arguments::Parsed;
use crate::commands::shared_options::{show_step_while, typed_out};

/// The version of the `hook-status` document.
const HOOK_STATUS_SCHEMA_VERSION: u32 = 1;

/// The problems the report shows without a warning sign.
const PLAIN_PROBLEMS: [&str; 3] = ["no-record", "disabled-by-env", "older-git"];

/// What a `saw hook` report needs from the system it runs on.
pub struct HookReportRun<'a> {
    pub environment: &'a Environment,
    pub output_is_terminal: bool,
    pub error_is_terminal: bool,
}

/// Report whether scan-on-clone is in place, the document on the output stream for `--json` and the
/// report on the error stream then.
pub fn run(parsed: &Parsed, needs: &HookReportRun<'_>, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> io::Result<u8> {
    let git = account_git(needs.environment)?;
    let here = here(&git);
    let found = show_step_while("checking scan-on-clone…", parsed, needs.environment, needs.error_is_terminal, err, || posture(&HookAccount::new(&git, needs.environment), here.as_deref(), &[]));
    if parsed.flag("json") {
        writeln!(out, "{}", document_text(&found, None))?;
        typed_out(parsed, needs.environment, needs.error_is_terminal, err).write(&report(&found, colour(needs, needs.error_is_terminal)))?;
    } else {
        typed_out(parsed, needs.environment, needs.output_is_terminal, out).write(&report(&found, colour(needs, needs.output_is_terminal)))?;
    }
    Ok(0)
}

/// A git that asks about the operator's account, with the sandbox its folders live in.
pub struct AccountGit {
    git: Git,
    sandbox: Sandbox,
}

impl AccountGit {
    /// Give the folder of the run that clones and copies go in.
    pub fn scratch(&self) -> &Scratch {
        self.sandbox.scratch()
    }
}

impl std::ops::Deref for AccountGit {
    type Target = Git;

    fn deref(&self) -> &Git {
        &self.git
    }
}

/// Make the git a command asks about the operator's account with, its hooks and folder empty.
pub fn account_git(environment: &Environment) -> io::Result<AccountGit> {
    let sandbox = Sandbox::new(environment.clone());
    let scratch = sandbox.scratch();
    let neutral = scratch.new_dir("git neutral", None)?.join("dir");
    std::fs::create_dir_all(&neutral)?;
    let git = Git::new(Folders { empty_hooks: scratch.new_dir("git hooks", None)?, neutral }, sandbox.env().os_variables().clone());
    Ok(AccountGit { git, sandbox })
}

/// Name the root of the repository the command runs in, if any.
pub fn here(git: &Git) -> Option<PathBuf> {
    std::env::current_dir().ok().and_then(|folder| repository_root(git, &folder))
}

/// Tell whether a stream takes colour.
pub fn colour(needs: &HookReportRun<'_>, on_a_terminal: bool) -> bool {
    saw_platform::terminal::supports_color(needs.environment, on_a_terminal)
}

fn repository_root(git: &Git, folder: &Path) -> Option<PathBuf> {
    folder_named(&top_level(&RepositoryQueries::new(git, None, folder))?)
}

/// Write the `hook-status` document as main writes it, with what a command changed, if it changes.
pub fn document_text(found: &Posture, changed: Option<&[String]>) -> String {
    let document = HookStatusDocument {
        schema_version: HOOK_STATUS_SCHEMA_VERSION,
        installed: found.installed,
        events: found.events.clone(),
        via: found.via.clone(),
        disabled_by_env: found.disabled_by_env,
        problems: found.problems.iter().map(|item| HookProblem { code: item.code.clone(), message: item.message.clone(), repair: Some(item.repair.clone()) }).collect(),
        changed: changed.map(<[String]>::to_vec),
    };
    to_string(&document, Style { indent: Some(2), compact_separators: false, ensure_ascii: true }).unwrap_or_default()
}

/// Write the status report, each line painted when colour is on.
pub fn report(found: &Posture, colour: bool) -> String {
    let painted = |text: &str, level: &str| paint(text, severity_colour(level), colour);
    let mut lines = Vec::new();
    if found.installed {
        lines.push(format!("{} ({})", painted("scan-on-clone: INSTALLED", "ok"), found.events.join(", ")));
    } else {
        lines.push(format!("{}  ·  enable with `saw hook install`", painted("scan-on-clone: not installed", "info")));
    }
    if found.via.iter().any(|way| way == "git-settings") {
        lines.push(painted("  saw's scan is also set in your git settings.", "info"));
    }
    for item in &found.problems {
        let prefix = if PLAIN_PROBLEMS.contains(&item.code.as_str()) { "  " } else { "  ⚠ " };
        lines.push(painted(&format!("{prefix}{}", item.message), "warning"));
    }
    lines.iter().map(|line| format!("{line}\n")).collect()
}
