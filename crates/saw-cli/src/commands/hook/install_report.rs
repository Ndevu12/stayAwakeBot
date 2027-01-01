//! `saw hook install`: puts saw's hooks in place and reports what was done, in text and in the
//! `hook-status` document for `--json`.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use saw_domains::hook_install::{lines, repositories_named_by, saw_executable, settle_hooks, DIM, OK, WARN};
use saw_domains::hook_posture::{not_reached_problems, posture, why_saws_hooks_may_not_run, HookAccount};
use saw_engine::planner::no_repository_in;
use saw_engine::policy::{resolve, Policy, PolicyRequest, Switches};
use saw_git::hook_settings::git_runs_settings_hooks;
use saw_git::holds_a_file::repository_around;
use saw_platform::files::{path_of_text, path_text};
use saw_platform::sandbox::paths::tidy;
use saw_ui::paint::paint;
use saw_ui::palette::severity_colour;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use super::show_status::{account_git, colour, document_text, here, HookReportRun};
use crate::arguments::Parsed;
use crate::commands::shared_options::{show_step_while, typed_out};

/// The command that tries the install again.
const AGAIN: &str = "saw hook install";

/// The line for a git that does not run saw's scan from its settings.
const OLDER_GIT: &str = "  update git to 2.54 or later so the repositories you already have are scanned too.";

/// Put saw's hooks in place and report it, the document on the output stream for `--json` and the
/// report on the error stream then.
pub fn run(parsed: &Parsed, needs: &HookReportRun<'_>, out: &mut dyn Write, err: &mut (dyn Write + Send)) -> io::Result<u8> {
    let git = account_git(needs.environment)?;
    let account = HookAccount::new(&git, needs.environment);
    let here = here(&git);
    let working_folder = std::env::current_dir()?;
    let named_config = parsed.path("config").map(Path::to_path_buf);
    let mut configured = Vec::new();
    if let Some(policy) = named_config.as_deref().and_then(|config| named_policy(config, &working_folder, err)) {
        configured = policy.configured_local_targets().map(<[String]>::to_vec).unwrap_or_default();
    }
    let named_paths = parsed.paths("paths");
    let patterns: Vec<SurrogateText> = if !named_paths.is_empty() {
        named_paths.to_vec()
    } else if !configured.is_empty() {
        configured.iter().map(SurrogateText::from).collect()
    } else {
        here.iter().map(|root| path_text(root)).collect()
    };
    let config = named_config.as_ref().map(|config| tidy(working_folder.join(config)));
    let mut said = Vec::new();
    let mut usable = || named_config.as_deref().is_some_and(|config| named_policy(config, &working_folder, &mut said).is_some());
    let (named, done) = show_step_while("installing scan-on-clone…", parsed, needs.environment, needs.error_is_terminal, err, || {
        let named = repositories_named_by(&account, &patterns);
        let done = settle_hooks(&account, saw_executable(&account), config.clone(), &mut usable, &named.roots);
        (named, done)
    });
    err.write_all(&said)?;
    let installed = HookAccount::new(&git, needs.environment);
    let as_json = parsed.flag("json");
    if let Some(problem) = &done.problem {
        writeln!(err, "error: {problem}")?;
        if as_json {
            writeln!(out, "{}", document_text(&posture(&installed, here.as_deref(), &named.roots), Some(&[])))?;
        }
        return Ok(done.code);
    }
    let settled = done.settled() && named.missing.is_empty() && named.empty.is_empty();
    let shown = |pattern: &SurrogateText| installed.shown(&path_of_text(pattern).unwrap_or_default());
    let missing: Vec<String> = named.missing.iter().map(|pattern| format!("{} does not exist, so no repository there got saw's hooks.", shown(pattern))).collect();
    let shown_empty: Vec<SurrogateText> = named.empty.iter().map(|pattern| shown(pattern).into()).collect();
    let unnamed = (!shown_empty.is_empty()).then(|| no_repository_in(&shown_empty, &needs.environment.home(), "given saw's hooks there", AGAIN));
    let outcome = lines(&installed, &done.actions, AGAIN, false);
    let headline = if settled { "✓ scan-on-clone installed — future `git clone` / `git pull` will be scanned automatically." } else { "scan-on-clone is NOT fully installed — see below." };
    let changed: Vec<String> = [headline.to_string()].into_iter().chain(missing.iter().cloned()).chain(unnamed.clone()).chain(outcome.iter().map(|(text, _)| text.clone())).collect();
    let (stream, on_a_terminal): (&mut dyn Write, bool) = if as_json {
        writeln!(out, "{}", document_text(&posture(&installed, here.as_deref(), &named.roots), Some(&changed)))?;
        (err, needs.error_is_terminal)
    } else {
        (out, needs.output_is_terminal)
    };
    let (mut report, colour) = (typed_out(parsed, needs.environment, on_a_terminal, stream), colour(needs, on_a_terminal));
    let painted = |text: &str, level: &str| paint(text, severity_colour(level), colour);
    if settled {
        writeln!(report, "{} — future `git clone` / `git pull` will be scanned automatically.", painted("✓ scan-on-clone installed", OK))?;
    } else {
        writeln!(report, "{}", painted(headline, WARN))?;
    }
    if let Some(config) = &config {
        writeln!(report, "  scanning with your config: {}", plain(&path_text(config), 4096))?;
        if let Some(repository) = config.parent().and_then(repository_around) {
            let said = format!("  ⚠ that config is inside the repository {}, so it is not in use there. Name a copy kept outside it: saw hook install -c <your config>", plain(&path_text(&repository), 4096));
            writeln!(report, "{}", painted(&said, WARN))?;
        }
    }
    for line in missing.iter().chain(unnamed.iter()) {
        writeln!(report, "{}", painted(&format!("  {line}"), WARN))?;
    }
    for (text, level) in &outcome {
        writeln!(report, "{}", painted(&format!("  {text}"), level))?;
    }
    writeln!(report, "{}", painted("  repositories you clone or create from now on get the hooks too.", DIM))?;
    writeln!(report, "{}", painted("  remove: saw hook uninstall", DIM))?;
    if let Some(obstacle) = why_saws_hooks_may_not_run(&installed) {
        writeln!(report, "{}", painted(&format!("  ⚠ {}", obstacle.message), WARN))?;
    }
    let runs_settings_hooks = git_runs_settings_hooks(&git);
    if !runs_settings_hooks {
        writeln!(report, "{}", painted(OLDER_GIT, WARN))?;
    }
    let known: Vec<PathBuf> = here.iter().cloned().chain(named.roots.iter().cloned()).collect();
    for item in not_reached_problems(&installed, &known, runs_settings_hooks) {
        writeln!(report, "{}", painted(&format!("  ⚠ {}", item.message), WARN))?;
    }
    Ok(if settled { 0 } else { 3 })
}

/// Read the config named on the command line, writing each notice on the error stream. Gives its
/// policy, or none when it cannot be applied.
fn named_policy(config: &Path, working_folder: &Path, err: &mut dyn Write) -> Option<Policy> {
    let request = PolicyRequest { named_config: Some(config), installed_with: None, working_folder, acts_on: "the current repository", switches: Switches::default() };
    let resolution = resolve(&request);
    for notice in &resolution.notices {
        let _ = writeln!(err, "{notice}");
    }
    resolution.policy
}
