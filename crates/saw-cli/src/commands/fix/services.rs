//! What a local `saw fix` is given: the engine's scan and planner, git, and the fix built and judged for each repository.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use saw_act::fix::{Destination, FixParts, FixVerdict, FolderScan, OpenedFix, Stopped, act_on, open_fix, prepared_verdict, ref_exists};
use saw_engine::policy::{Policy, PolicyBytes};
use saw_engine::scan::{ScanProgress, ScanSession};
use saw_act::remediator::{FixOnWorkers, FixServices, FixWorkers, Progress, SweepShown};
use saw_git::Git;
use saw_git::remote::GitRunner;
use saw_platform::sandbox::scratch::Scratch;
use saw_platform::deadline::Deadline;
use saw_platform::env::Environment;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_engine::planner::{TargetKind, bare_run_targets, no_repository_in};
use saw_engine::scan::LocalRun;
use saw_git::origin::origin_slug;
use saw_platform::env::process_environment;
use saw_platform::network::{self, Request};
use saw_ui::live_output::{SweepBoard, finished_line, show_spinner_while};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::local_time::Now;

use super::choices_made::ChoicesMade;
use super::kit::FixKit;
use super::remote::RemoteFixWorkers;
use super::pull_request::{github_sign_in_lines, open_fix_pull_requests_check, repository_token, submitted};
use super::review_text::ReportedReview;
use crate::commands::discard::{branch_outcome, pull_request_outcome};

/// The engine's run, the policy's parts and the targets the config names.
pub struct LocalFix<'a, 'p> {
    pub run: &'a LocalRun<'a>,
    pub session: &'a ScanSession,
    pub policy: &'a Policy,
    pub parts: &'p FixParts<'p>,
    pub configured: Vec<String>,
    pub working_folder: PathBuf,
    pub opened: Mutex<Vec<Opened<'p>>>,
    pub workers_build_from: WorkerSource<'a>,
}

/// What each worker of a sweep builds its own session, policy and fix parts from.
pub struct WorkerSource<'a> {
    pub environment: &'a Environment,
    pub bytes: &'a PolicyBytes,
    pub now: Now,
    pub auditors: &'a Arc<dyn AuditorPrograms>,
    pub stamp: &'a str,
}

/// Acts on the items of a local fix on several workers: each worker's own session, policy and fix
/// parts, and the fixes opened before the sweep, each taken by the worker that acts on it.
pub struct LocalWorkers<'w, 'a> {
    from: &'w WorkerSource<'w>,
    git: &'w Git,
    home: &'w Path,
    opened: &'w Mutex<Vec<Opened<'a>>>,
}

/// One worker's own scan session and policy, its scratch area released when the worker ends.
pub struct FixWorker {
    session: ScanSession,
    policy: saw_engine::policy::Policy,
}

impl Drop for FixWorker {
    fn drop(&mut self) {
        for reason in self.session.release() {
            eprintln!("saw: left behind {reason}");
        }
    }
}

/// One item's fix as opened: its repository and base, and its open copy with the engine's first scan, or why none was opened.
pub type Opened<'a> = ((PathBuf, Option<String>), Result<(OpenedFix<'a>, FolderScan), Stopped>);

/// Hears nothing of the scan of the fix copies.
struct Unheard;

impl ScanProgress for Unheard {}

/// Writes each line of a fix run to the error stream: a spinner over each step and a board over a
/// sweep on several workers when `live`, the board in colour when `colour` and cut to what `width` reads.
pub struct ErrorLines {
    pub live: bool,
    pub colour: bool,
    pub width: std::sync::Arc<dyn Fn() -> usize + Send + Sync>,
}

impl ErrorLines {
    /// Lines with no live output.
    pub fn plain() -> ErrorLines {
        ErrorLines { live: false, colour: false, width: std::sync::Arc::new(|| 80) }
    }
}

/// Shows a sweep's targets on its live board.
struct OnTheBoard<'b>(&'b SweepBoard);

impl SweepShown for OnTheBoard<'_> {
    fn started(&self, label: &str) {
        self.0.started(label);
    }

    fn finished(&self, label: &str, tag: &str, detail: &str, block: &str) {
        self.0.finished_with_block(label, tag, detail, block.as_bytes());
    }
}

/// Writes a line on the error stream as each target of a sweep finishes.
struct FinishedLines {
    total: usize,
    done: std::cell::Cell<usize>,
}

impl SweepShown for FinishedLines {
    fn started(&self, _label: &str) {}

    fn finished(&self, label: &str, tag: &str, detail: &str, block: &str) {
        self.done.set(self.done.get() + 1);
        eprintln!("{}", finished_line(self.done.get(), self.total, tag, label, detail));
        if !block.is_empty() {
            eprintln!("{}", block.trim_end_matches('\n'));
        }
    }
}

impl Progress for ErrorLines {
    fn enabled(&self) -> bool {
        self.live
    }

    fn swept(&self, total: usize, work: &mut dyn FnMut(&dyn SweepShown)) {
        if !self.live {
            return work(&FinishedLines { total, done: std::cell::Cell::new(0) });
        }
        let width = std::sync::Arc::clone(&self.width);
        let board = SweepBoard::new("Fixing", total, Box::new(move || width()), self.colour);
        board.drawn_while(&mut std::io::stderr(), || work(&OnTheBoard(&board)));
    }

    fn line(&self, text: &str) {
        eprintln!("{text}");
    }

    fn target(&self, _label: &str, _index: usize, _of: usize) {}

    fn start(&self, _steps: usize) {}
}

impl<'p> LocalFix<'_, 'p> {
    /// The fix parts, with the operator's answers for an asking run.
    fn parts_asking(&self, ask: bool) -> FixParts<'p> {
        FixParts { resolver: self.parts.resolver.filter(|_| ask), ..*self.parts }
    }

    fn prepared(&self, repo: &Path, base: Option<&str>, destination: Destination, ask: bool, spin: bool) -> FixVerdict {
        let taken = take_opened(&self.opened, repo, base);
        prepared(self.parts, &self.parts_asking(ask), &self.run.home, taken, repo, base, destination, spin)
    }
}

/// Name a repository by its GitHub slug, else by its folder with the home written `~`.
fn label(git: &Git, home: &Path, repo: &Path) -> String {
    if let Some(slug) = origin_slug(git, repo) {
        return slug;
    }
    repo.display().to_string().replace(&home.display().to_string(), "~")
}

/// Take the fix opened before the sweep for a repository and base, None when none was.
fn take_opened<'a>(opened: &Mutex<Vec<Opened<'a>>>, repo: &Path, base: Option<&str>) -> Option<Result<(OpenedFix<'a>, FolderScan), Stopped>> {
    let item = (repo.to_path_buf(), base.map(str::to_string));
    let mut opened = opened.lock().unwrap_or_else(PoisonError::into_inner);
    opened.iter().position(|(key, _)| *key == item).map(|at| opened.remove(at).1)
}

/// Prepare one repository's fix from the fix opened before the sweep, else one opened with `opening`, acting with `acting`, and judge it.
#[allow(clippy::too_many_arguments)]
fn prepared<'a>(opening: &FixParts<'_>, acting: &FixParts<'_>, home: &Path, taken: Option<Result<(OpenedFix<'a>, FolderScan), Stopped>>, repo: &Path, base: Option<&str>, destination: Destination, spin: bool) -> FixVerdict {
    let label = if destination == Destination::NoOrigin { repo.display().to_string().replace(&home.display().to_string(), "~") } else { label(opening.git, home, repo) };
    let ready = show_spinner_while(&format!("scanning {label}…"), &mut std::io::stderr(), spin, || {
        taken.unwrap_or_else(|| open_fix(opening, repo, base).map(|fix| {
            let scan = opening.reads.planned(&fix.planned(), &repo.display().to_string());
            (fix, scan)
        }))
    });
    let built = show_spinner_while(&format!("fixing {label}…"), &mut std::io::stderr(), spin, || ready.and_then(|(fix, scan)| act_on(acting, fix, scan)));
    prepared_verdict(&label, repo, built, &ReportedReview, destination)
}

impl WorkerSource<'_> {
    /// Build one worker's own session and policy on its thread, or say why they could not be built.
    pub fn worker(&self) -> Result<FixWorker, String> {
        let policy = self.bytes.policy().ok_or("the worker could not build the run's policy again")?;
        let session = ScanSession::open(self.environment.clone(), &policy, self.now, Deadline::none(), Arc::clone(self.auditors)).map_err(|error| error.to_string())?;
        Ok(FixWorker { session, policy })
    }

    /// Act with a worker's own fix parts, or say why they could not be built.
    pub fn with_parts<T>(&self, worker: &FixWorker, act: impl for<'p> FnOnce(&'p FixParts<'p>) -> T) -> Result<T, String> {
        let kit = FixKit::open(&worker.session, &worker.policy)?;
        Ok(kit.with_parts(self.environment, self.stamp, None::<&RefCell<ChoicesMade<'_>>>, act))
    }
}

impl LocalWorkers<'_, '_> {
    /// Act with a worker's own fix parts, or say why they could not be built.
    fn with_parts<T>(&self, worker: &FixWorker, act: impl for<'p> FnOnce(&'p FixParts<'p>) -> T) -> Result<T, String> {
        self.from.with_parts(worker, act)
    }
}

impl FixWorkers for LocalWorkers<'_, '_> {
    type Verdict = FixVerdict;
    type Worker = FixWorker;

    fn worker(&self) -> Result<FixWorker, String> {
        self.from.worker()
    }

    fn act_token(&self, token: Option<&str>, source: Option<&str>, repo: &Path) -> (Option<String>, Option<String>) {
        repository_token(token, source, origin_slug(self.git, repo).as_deref(), self.from.environment)
    }

    fn prepare_fix(&self, worker: &mut FixWorker, repo: &Path, base: Option<&str>) -> Result<Option<FixVerdict>, String> {
        let taken = take_opened(self.opened, repo, base);
        self.with_parts(worker, |parts| Some(prepared(parts, parts, self.home, taken, repo, base, Destination::Local, false)))
    }

    fn submit_fix_pr(&self, worker: &mut FixWorker, repo: &Path, token: Option<&str>, base: Option<&str>) -> Result<Option<FixVerdict>, String> {
        if let Some(slug) = origin_slug(self.git, repo) {
            let entries = process_environment();
            let transport = |request: &Request| network::fetch(request, &entries);
            return self.with_parts(worker, |parts| Some(submitted(&transport, parts, repo, &slug, token, base, false)));
        }
        let taken = take_opened(self.opened, repo, base);
        self.with_parts(worker, |parts| Some(prepared(parts, parts, self.home, taken, repo, base, Destination::NoOrigin, false)))
    }
}

impl<'p> FixOnWorkers for LocalFix<'_, 'p> {
    type Workers<'w> = LocalWorkers<'w, 'p> where Self: 'w;

    fn workers(&self) -> LocalWorkers<'_, 'p> {
        LocalWorkers { from: &self.workers_build_from, git: self.parts.git, home: &self.run.home, opened: &self.opened }
    }
}

impl FixServices for LocalFix<'_, '_> {
    type Verdict = FixVerdict;

    fn home(&self) -> PathBuf {
        self.run.home.clone()
    }

    fn bare_run_targets(&self) -> Vec<SurrogateText> {
        bare_run_targets(&self.configured, &self.run.home)
    }

    fn enclosing_repo_root(&self) -> PathBuf {
        self.working_folder.clone()
    }

    fn local_repos(&self, patterns: &[SurrogateText], _sweep: bool) -> Vec<PathBuf> {
        planned_repositories(self.run, patterns)
    }

    fn no_repository_in(&self, patterns: &[SurrogateText]) -> String {
        no_repository_in(patterns, &self.run.home, "changed", "saw fix")
    }

    fn resolve_token(&self) -> (Option<String>, Option<String>) {
        github_sign_in_lines(self.parts.environment)
    }

    fn preflight(&self, token: Option<&str>) -> Option<String> {
        open_fix_pull_requests_check(token, self.parts.environment)
    }

    fn act_token(&self, token: Option<&str>, source: Option<&str>, repo: &Path) -> (Option<String>, Option<String>) {
        repository_token(token, source, origin_slug(self.parts.git, repo).as_deref(), self.parts.environment)
    }

    fn ref_exists(&self, repo: &Path, name: &str) -> bool {
        ref_exists(self.parts.git, repo, name)
    }

    fn attended(&self) -> bool {
        use std::io::IsTerminal;
        std::io::stdin().is_terminal() && std::io::stderr().is_terminal() && !self.parts.environment.is_ci()
    }

    fn open_all(&self, items: &[(PathBuf, Option<String>)]) {
        let mut opened: Vec<Opened<'_>> = items.iter().map(|(repo, base)| ((repo.clone(), base.clone()), open_fix(self.parts, repo, base.as_deref()).map(|fix| (fix, unscanned())))).collect();
        let mut targets = Vec::new();
        let mut scanned_for = Vec::new();
        for (index, (_, ready)) in opened.iter().enumerate() {
            let Ok((fix, _)) = ready else { continue };
            targets.push(fix.planned());
            scanned_for.push(index);
        }
        let scans = self.session.scan_targets(self.policy, false, &targets, &mut Unheard);
        for (index, scan) in scanned_for.into_iter().zip(scans) {
            if let Ok((_, first)) = &mut opened[index].1 {
                *first = FolderScan::from(scan.result);
            }
        }
        *self.opened.lock().unwrap_or_else(PoisonError::into_inner) = opened;
    }

    fn prepare_fix(&self, repo: &Path, base: Option<&str>, spin: bool, ask: bool) -> Result<Option<FixVerdict>, String> {
        Ok(Some(self.prepared(repo, base, Destination::Local, ask, spin)))
    }

    fn submit_fix_pr(&self, repo: &Path, token: Option<&str>, base: Option<&str>, spin: bool, ask: bool) -> Result<Option<FixVerdict>, String> {
        if let Some(slug) = origin_slug(self.parts.git, repo) {
            let entries = process_environment();
            let transport = |request: &Request| network::fetch(request, &entries);
            return Ok(Some(submitted(&transport, &self.parts_asking(ask), repo, &slug, token, base, spin)));
        }
        Ok(Some(self.prepared(repo, base, Destination::NoOrigin, ask, spin)))
    }

    fn discard_branch(&self, repo: &Path) -> Result<String, String> {
        Ok(branch_outcome(self.parts.git, self.parts.scratch, repo, &self.run.home))
    }

    fn discard_pr(&self, repo: &Path, token: Option<&str>) -> Result<String, String> {
        pull_request_outcome(self.parts.git, repo, &self.run.home, token)
    }
}

/// The repositories the engine plans for the patterns, each once, in the plan's order.
pub fn planned_repositories(run: &LocalRun<'_>, patterns: &[SurrogateText]) -> Vec<PathBuf> {
    let Ok(plan) = run.plan(patterns) else { return Vec::new() };
    let mut repos: Vec<PathBuf> = Vec::new();
    for target in plan.targets.iter().filter(|target| target.kind == TargetKind::Repository) {
        if !repos.contains(&target.root) {
            repos.push(target.root.clone());
        }
    }
    repos
}

/// The run's start written as its header shows it.
pub fn header(now: &Now) -> String {
    format!("Security fix — {}", saw_utils::local_time::iso_text(now))
}

/// The first scan of a fix copy the engine could not plan: a gap the fix fails closed on.
fn unscanned() -> FolderScan {
    FolderScan { error: Some("the fix copy could not be planned".to_string()), ..FolderScan::default() }
}

impl RemoteFixWorkers for WorkerSource<'_> {
    type Verdict = FixVerdict;
    type Worker = FixWorker;

    fn worker(&self) -> Result<FixWorker, String> {
        WorkerSource::worker(self)
    }

    fn cloning<'w>(&'w self, worker: &'w FixWorker) -> (&'w dyn GitRunner, &'w Scratch) {
        (worker.session.git(), worker.session.scratch())
    }

    fn submit(&self, worker: &FixWorker, clone: &Path, slug: &str, token: Option<&str>) -> Result<FixVerdict, String> {
        let entries = process_environment();
        let transport = |request: &Request| network::fetch(request, &entries);
        self.with_parts(worker, |parts| submitted(&transport, parts, clone, slug, token, None, false))
    }
}
