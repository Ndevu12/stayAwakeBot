//! What a local `saw fix` is given: the engine's scan and planner, git, and the fix built and judged for each repository.

use saw_model::fix_report::discarded::DiscardOutcome;
use std::cell::RefCell;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use saw_act::fix::arrival_questions::Asking;
use saw_act::fix::{Destination, FixParts, FixVerdict, FolderScan, OpenedFix, ShowStep, Stopped, act_on, open_fix, prepared_verdict, ref_exists};
use saw_engine::policy::{JudgedRepository, Policy, PolicyBytes};
use saw_engine::scan::{ScanProgress, ScanSession};
use saw_act::remediator::{FixOnWorkers, FixServices, FixWorkers, Progress, ShownNothing, SweepShown, shown_from_home};
use saw_git::Git;
use saw_git::remote::GitRunner;
use saw_platform::sandbox::scratch::Scratch;
use saw_platform::deadline::Deadline;
use saw_platform::env::Environment;
use saw_platform::programs::auditors::AuditorPrograms;
use saw_engine::planner::{TargetKind, no_repository_in};
use saw_engine::scan::LocalRun;
use saw_git::origin::origin_slug;
use saw_platform::network::{NetworkError, Request, Response};
use saw_present::live_output::show_status_while;
use saw_present::progress_events::{ProgressEvents, StepAt};
use saw_ui::live_output::{SweepBoard, Typewriter, finished_line, show_spinner_while};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::local_time::Now;

use super::choices_made::AskedThroughTheRun;
use super::kit::FixKit;
use super::remote::RemoteFixWorkers;
use super::pull_request::{github_sign_in_lines, open_fix_pull_requests_check, repository_token, submitted, submitted_from_a_clone};
use super::review_text::ReportedReview;
use crate::commands::config_left_out::say_config_left_out;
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
    pub progress: &'a dyn Progress,
}

/// What each worker of a sweep builds its own session, policy and fix parts from.
pub struct WorkerSource<'a> {
    /// What sends each request to GitHub.
    pub transport: &'a (dyn Fn(&Request) -> Result<Response, NetworkError> + Sync),
    pub git: &'a Git,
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
    pub(super) session: ScanSession,
    pub(super) policy: Policy,
}

/// One item's fix as opened: its repository and base, and its open copy with the engine's first scan, or why none was opened.
pub type Opened<'a> = ((PathBuf, Option<String>), Result<(OpenedFix<'a>, FolderScan), Stopped>);

/// Hears nothing of the scan of the fix copies.
struct Unheard;

impl ScanProgress for Unheard {}

/// Writes each line of a fix run to the error stream: a spinner over each step and a board over a
/// sweep on several workers when `live`, the board in colour when `colour` and cut to what `width` reads.
/// A run with progress events writes those and no line for a person but why it stops.
pub struct ErrorLines<'r, 'e> {
    pub live: bool,
    pub colour: bool,
    pub width: std::sync::Arc<dyn Fn() -> usize + Send + Sync>,
    pub events: Option<&'r ProgressEvents<'e>>,
}

impl ErrorLines<'_, '_> {
    /// Lines with no live output.
    pub fn plain() -> ErrorLines<'static, 'static> {
        ErrorLines { live: false, colour: false, width: std::sync::Arc::new(|| 80), events: None }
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

impl Progress for ErrorLines<'_, '_> {
    fn enabled(&self) -> bool {
        self.live
    }

    fn swept(&self, total: usize, work: &mut dyn FnMut(&dyn SweepShown)) {
        if self.events.is_some() {
            return work(&ShownNothing);
        }
        if !self.live {
            return work(&FinishedLines { total, done: std::cell::Cell::new(0) });
        }
        let width = std::sync::Arc::clone(&self.width);
        let board = SweepBoard::new("Fixing", total, Box::new(move || width()), self.colour);
        board.drawn_while(&mut std::io::stderr(), || work(&OnTheBoard(&board)));
    }

    fn line(&self, text: &str) {
        if self.events.is_none() {
            self.refusal(text);
        }
    }

    fn refusal(&self, text: &str) {
        let _ = Typewriter::new(&mut std::io::stderr(), self.live).line(text);
    }

    fn step(&self, label: &str, spin: bool, work: &mut dyn FnMut()) {
        match self.events {
            Some(events) => show_status_while(label, StepAt::default(), events, &mut std::io::stderr(), false, work),
            None => show_spinner_while(label, &mut std::io::stderr(), spin, work),
        }
    }

    fn target(&self, label: &str, index: usize, of: usize) {
        if let Some(events) = self.events {
            let _ = events.target(&label.into(), StepAt { index: u64::try_from(index).ok(), of: u64::try_from(of).ok() });
        }
    }

    fn start(&self, steps: usize) {
        if let Some(events) = self.events {
            let _ = events.start(u64::try_from(steps).ok());
        }
    }
}

/// Runs a step on a worker of a sweep, which shows each repository and none of its steps.
pub(super) fn unshown(_label: &str, work: &mut dyn FnMut()) {
    work();
}

impl<'p> LocalFix<'_, 'p> {
    /// What shows each step of one repository's fix, with a spinner when `spin`.
    fn shown(&self, spin: bool) -> impl Fn(&str, &mut dyn FnMut()) + '_ {
        move |label, work| self.progress.step(label, spin, work)
    }

    /// The fix parts, with the operator's answers for an asking run.
    fn parts_asking(&self, ask: bool) -> FixParts<'p> {
        FixParts { resolver: self.parts.resolver.filter(|_| ask), ..*self.parts }
    }

    fn prepared(&self, repo: &Path, base: Option<&str>, destination: Destination, ask: bool, spin: bool) -> Result<FixVerdict, String> {
        let taken = take_opened(&self.opened, repo, base);
        self.acting_on(repo, ask, |parts| prepared(self.parts, parts, &self.run.home, taken, repo, base, destination, &self.shown(spin)))
    }

    /// Say on the error stream which of these repositories hold the installed config.
    pub(super) fn say_config_left_out(&self, repos: &[PathBuf]) {
        let judged = repos.iter().map(|repo| JudgedRepository::Around(repo));
        let _ = say_config_left_out(&self.policy.bytes().recorded_files(), judged, self.parts.git, &self.run.home, &mut io::stderr());
    }

    /// Act on a repository with the run's fix parts, or with parts under saw's own policy for one that holds the installed config.
    fn acting_on<T>(&self, repo: &Path, ask: bool, act: impl FnOnce(&FixParts<'_>) -> T) -> Result<T, String> {
        match self.workers_build_from.own_worker(JudgedRepository::Around(repo))? {
            None => Ok(act(&self.parts_asking(ask))),
            Some(own) => own.with_parts_asking(&self.workers_build_from, self.parts.resolver.filter(|_| ask), act),
        }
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

/// Prepare one repository's fix from the fix opened before the sweep, else one opened with `opening`, acting with `acting`, and judge it, each step shown.
#[allow(clippy::too_many_arguments)]
fn prepared<'a>(opening: &FixParts<'_>, acting: &FixParts<'_>, home: &Path, taken: Option<Result<(OpenedFix<'a>, FolderScan), Stopped>>, repo: &Path, base: Option<&str>, destination: Destination, show: ShowStep<'_>) -> FixVerdict {
    let label = if destination == Destination::NoOrigin { repo.display().to_string().replace(&home.display().to_string(), "~") } else { label(opening.git, home, repo) };
    let ready = taken.unwrap_or_else(|| opened_and_scanned(opening, repo, base, &label, show));
    let built = in_a_step(show, &format!("fixing {label}…"), || ready.and_then(|(fix, scan)| act_on(acting, fix, scan)));
    prepared_verdict(&label, repo, built, &ReportedReview, destination)
}

/// Open a repository's fix and scan its copy, as one shown step.
pub(super) fn opened_and_scanned<'a>(parts: &FixParts<'a>, repo: &Path, base: Option<&str>, label: &str, show: ShowStep<'_>) -> Result<(OpenedFix<'a>, FolderScan), Stopped> {
    in_a_step(show, &format!("scanning {label}…"), || {
        open_fix(parts, repo, base).map(|fix| {
            let scan = parts.reads.planned(&fix.planned(), &repo.display().to_string());
            (fix, scan)
        })
    })
}

/// Give what some work gives, run as one shown step.
pub(crate) fn in_a_step<T>(show: ShowStep<'_>, label: &str, work: impl FnOnce() -> T) -> T {
    let (mut work, mut given) = (Some(work), None);
    show(label, &mut || given = work.take().map(|work| work()));
    given.expect("a shown step runs its work")
}

impl WorkerSource<'_> {
    /// Build one worker's own session and policy on its thread, or say why they could not be built.
    pub fn worker(&self) -> Result<FixWorker, String> {
        self.worker_under(self.bytes)
    }

    /// Build a worker under saw's own policy for a repository that holds the installed config, None for any other.
    pub(super) fn own_worker(&self, judged: JudgedRepository<'_>) -> Result<Option<FixWorker>, String> {
        self.bytes.recorded_files().held_by(judged, self.git).map(|_| self.worker_under(&self.bytes.without_the_config())).transpose()
    }

    fn worker_under(&self, bytes: &PolicyBytes) -> Result<FixWorker, String> {
        let policy = bytes.policy().ok_or("the worker could not build the run's policy again")?;
        let session = ScanSession::open(self.environment.clone(), &policy, self.now, Deadline::none(), Arc::clone(self.auditors)).map_err(|error| error.to_string())?;
        Ok(FixWorker { session, policy })
    }

    /// Act with a worker's own fix parts, or say why they could not be built.
    pub fn with_parts<T>(&self, worker: &FixWorker, act: impl for<'p> FnOnce(&'p FixParts<'p>) -> T) -> Result<T, String> {
        worker.with_parts(self, act)
    }
}

impl FixWorker {
    fn with_parts<T>(&self, from: &WorkerSource<'_>, act: impl for<'p> FnOnce(&'p FixParts<'p>) -> T) -> Result<T, String> {
        self.with_parts_asking(from, None, act)
    }

    /// Act with this worker's fix parts, asking the operator through the run's own questions when some are given.
    pub(super) fn with_parts_asking<T>(&self, from: &WorkerSource<'_>, asking: Option<Asking<'_>>, act: impl for<'p> FnOnce(&'p FixParts<'p>) -> T) -> Result<T, String> {
        let kit = FixKit::open(&self.session, &self.policy)?;
        let asking = asking.map(|asking| RefCell::new(AskedThroughTheRun(asking)));
        Ok(kit.with_parts(from.environment, from.stamp, asking.as_ref(), act))
    }
}

impl LocalWorkers<'_, '_> {
    /// Act on a repository with a worker's fix parts, or with parts under saw's own policy for one that holds
    /// the installed config, or say why they could not be built.
    fn acting_on<T>(&self, worker: &FixWorker, repo: &Path, act: impl for<'p> FnOnce(&'p FixParts<'p>) -> T) -> Result<T, String> {
        match self.from.own_worker(JudgedRepository::Around(repo))? {
            None => self.from.with_parts(worker, act),
            Some(own) => self.from.with_parts(&own, act),
        }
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
        self.acting_on(worker, repo, |parts| Some(prepared(parts, parts, self.home, taken, repo, base, Destination::Local, &unshown)))
    }

    fn submit_fix_pr(&self, worker: &mut FixWorker, repo: &Path, token: Option<&str>, base: Option<&str>) -> Result<Option<FixVerdict>, String> {
        if let Some(slug) = origin_slug(self.git, repo) {
            return self.acting_on(worker, repo, |parts| Some(submitted(self.from.transport, parts, repo, &slug, token, base, &unshown)));
        }
        let taken = take_opened(self.opened, repo, base);
        self.acting_on(worker, repo, |parts| Some(prepared(parts, parts, self.home, taken, repo, base, Destination::NoOrigin, &unshown)))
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
        self.run.bare_run_targets(&self.configured)
    }

    fn enclosing_repo_root(&self) -> PathBuf {
        self.working_folder.clone()
    }

    fn local_repos(&self, patterns: &[SurrogateText], sweep: bool) -> Vec<PathBuf> {
        let repos = planned_repositories(self.run, patterns);
        if sweep {
            self.say_config_left_out(&repos);
        }
        repos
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
        let (only, home) = (items.first().filter(|_| items.len() == 1), &self.run.home);
        let label = only.map_or_else(|| format!("{} targets", items.len()), |(repo, _)| origin_slug(self.parts.git, repo).unwrap_or_else(|| shown_from_home(repo, home)));
        let scans = in_a_step(&self.shown(self.progress.enabled()), &format!("scanning {label}…"), || self.session.scan_targets(self.policy, false, &targets, &mut Unheard));
        for (index, scan) in scanned_for.into_iter().zip(scans) {
            if let Ok((_, first)) = &mut opened[index].1 {
                *first = FolderScan::from(scan.result);
            }
        }
        *self.opened.lock().unwrap_or_else(PoisonError::into_inner) = opened;
    }

    fn prepare_fix(&self, repo: &Path, base: Option<&str>, spin: bool, ask: bool) -> Result<Option<FixVerdict>, String> {
        self.prepared(repo, base, Destination::Local, ask, spin).map(Some)
    }

    fn submit_fix_pr(&self, repo: &Path, token: Option<&str>, base: Option<&str>, spin: bool, ask: bool) -> Result<Option<FixVerdict>, String> {
        if let Some(slug) = origin_slug(self.parts.git, repo) {
            return self.acting_on(repo, ask, |parts| Some(submitted(self.workers_build_from.transport, parts, repo, &slug, token, base, &self.shown(spin))));
        }
        self.prepared(repo, base, Destination::NoOrigin, ask, spin).map(Some)
    }

    fn discard_branch(&self, repo: &Path) -> Result<DiscardOutcome, String> {
        Ok(branch_outcome(self.parts.git, self.parts.scratch, repo, &self.run.home))
    }

    fn discard_pr(&self, repo: &Path, token: Option<&str>) -> Result<DiscardOutcome, String> {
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

    fn say_config_left_out(&self, slugs: &[String], err: &mut dyn Write) -> io::Result<()> {
        let judged = slugs.iter().map(|slug| JudgedRepository::OnGithub(slug));
        say_config_left_out(&self.bytes.recorded_files(), judged, self.git, &self.environment.home(), err)
    }

    fn submit(&self, worker: &FixWorker, clone: &Path, slug: &str, token: Option<&str>) -> Result<FixVerdict, String> {
        let own = self.own_worker(JudgedRepository::OnGithub(slug))?;
        self.with_parts(own.as_ref().unwrap_or(worker), |parts| submitted_from_a_clone(self.transport, parts, clone, slug, token, &unshown))
    }
}
