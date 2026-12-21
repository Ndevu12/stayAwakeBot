//! `saw fix` across GitHub repositories: each one cloned into a folder of the run, its fix built there
//! and opened or updated as its pull request.

use std::io::{self, Write};
use std::path::Path;

use saw_ui::live_output::show_spinner_while;

use saw_act::remediator::{FixOutcome, FixVerdict, Progress, graded_fix, review, run_fix_sweep};

use crate::commands::remote_sweep::{SweepReach, repositories_word};
use crate::commands::remote_targets::{NamedOnLine, remote_scope};

/// How many commits of each repository a sweep clones.
const CLONE_DEPTH: i64 = 50;

/// Fix each GitHub repository the sweep resolves, `submit(clone, slug, token)` opening its pull request
/// from the clone, one outcome per repository, up to `workers` at once.
pub fn fix_remote<V: FixVerdict>(
    reach: &SweepReach<'_>,
    named: &NamedOnLine<'_>,
    submit: &dyn Fn(&Path, &str, Option<&str>, bool) -> V,
    progress: &dyn Progress,
    workers: usize,
    attended: bool,
    err: &mut dyn Write,
) -> io::Result<Vec<FixOutcome<V>>> {
    let Some(targets) = reach.targets(named, err)? else { return Ok(Vec::new()) };
    let count = targets.slugs.len();
    let scope = remote_scope(&NamedOnLine { slugs: named.slugs, users: &[], orgs: &[] }, reach.accounts);
    writeln!(err, "Sweeping {count} GitHub {} ({scope})…", repositories_word(count))?;
    let make_outcome = |index: usize, spin: bool| {
        let slug = &targets.slugs[index];
        let (token, refusal) = reach.acting_token(&targets, slug);
        if let Some(refusal) = refusal {
            return review(format!("{slug}: {refusal}"), slug);
        }
        let Ok(folder) = reach.scratch.new_dir("a clone", None) else { return review(format!("{slug}: clone failed (check token access)"), slug) };
        let clone = folder.join("repo");
        let cloned = show_spinner_while(&format!("cloning {slug}…"), &mut std::io::stderr(), spin, || reach.cloner(token.as_deref()).clone_into(slug, CLONE_DEPTH, &clone));
        let outcome = if cloned {
            graded_fix(|| Ok(Some(submit(&clone, slug, token.as_deref(), spin))), slug, attended)
        } else {
            review(format!("{slug}: clone failed (check token access)"), slug)
        };
        let why = reach.scratch.release_path(&folder);
        if !why.is_empty() {
            eprintln!("saw: left behind the clone at {}: {why}", folder.display());
        }
        outcome
    };
    progress.start(count);
    Ok(run_fix_sweep(&targets.slugs, &make_outcome, progress, workers.min(count)))
}
