//! Tests that a local fix of several repositories acts on them on several workers at once and reports in submission order.

use saw_model::fix_report::discarded::DiscardOutcome;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use saw_act::remediator::{FixOnWorkers, FixServices, FixVerdict, FixWorkers, Grade, Progress, SweepShown, fix_local};
use saw_utils::encodings::surrogate_text::SurrogateText;

/// A verdict that names its repository.
struct Named(String);

impl FixVerdict for Named {
    fn grade(&self) -> Grade {
        Grade::Done
    }
    fn acted(&self) -> bool {
        true
    }
    fn render(&self, _attended: bool) -> String {
        format!("fixed {}", self.0)
    }
}

/// Two repositories whose fixes each wait, up to `wait`, for the other to be in progress too.
struct Meeting {
    in_progress: AtomicUsize,
    most_at_once: AtomicUsize,
    wait: Duration,
}

impl Meeting {
    fn waiting(wait: Duration) -> Meeting {
        Meeting { in_progress: AtomicUsize::new(0), most_at_once: AtomicUsize::new(0), wait }
    }

    fn act(&self, repo: &Path) -> Result<Option<Named>, String> {
        let now = self.in_progress.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_at_once.fetch_max(now, Ordering::SeqCst);
        let until = Instant::now() + self.wait;
        while self.in_progress.load(Ordering::SeqCst) < 2 && self.most_at_once.load(Ordering::SeqCst) < 2 && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(1));
        }
        if repo.ends_with("first") {
            std::thread::sleep(Duration::from_millis(50));
        }
        self.in_progress.fetch_sub(1, Ordering::SeqCst);
        Ok(Some(Named(repo.display().to_string())))
    }
}

impl FixServices for Meeting {
    type Verdict = Named;
    fn home(&self) -> PathBuf {
        PathBuf::from("/home")
    }
    fn bare_run_targets(&self) -> Vec<SurrogateText> {
        Vec::new()
    }
    fn enclosing_repo_root(&self) -> PathBuf {
        PathBuf::from("/work")
    }
    fn local_repos(&self, _patterns: &[SurrogateText], _sweep: bool) -> Vec<PathBuf> {
        vec![PathBuf::from("/work/first"), PathBuf::from("/work/second")]
    }
    fn no_repository_in(&self, _patterns: &[SurrogateText]) -> String {
        String::new()
    }
    fn resolve_token(&self) -> (Option<String>, Option<String>) {
        (None, None)
    }
    fn preflight(&self, _token: Option<&str>) -> Option<String> {
        None
    }
    fn act_token(&self, token: Option<&str>, _source: Option<&str>, _repo: &Path) -> (Option<String>, Option<String>) {
        (token.map(str::to_string), None)
    }
    fn ref_exists(&self, _repo: &Path, _name: &str) -> bool {
        true
    }
    fn attended(&self) -> bool {
        false
    }
    fn prepare_fix(&self, repo: &Path, _base: Option<&str>, _spin: bool, _ask: bool) -> Result<Option<Named>, String> {
        self.act(repo)
    }
    fn submit_fix_pr(&self, repo: &Path, _token: Option<&str>, _base: Option<&str>, _spin: bool, _ask: bool) -> Result<Option<Named>, String> {
        self.act(repo)
    }
    fn discard_branch(&self, _repo: &Path) -> Result<DiscardOutcome, String> {
        Ok(DiscardOutcome::done(String::new()))
    }
    fn discard_pr(&self, _repo: &Path, _token: Option<&str>) -> Result<DiscardOutcome, String> {
        Ok(DiscardOutcome::done(String::new()))
    }
}

impl FixOnWorkers for Meeting {
    type Workers<'w> = &'w Meeting;
    fn workers(&self) -> &Meeting {
        self
    }
}

impl FixWorkers for &Meeting {
    type Verdict = Named;
    type Worker = ();
    fn worker(&self) -> Result<(), String> {
        Ok(())
    }
    fn act_token(&self, token: Option<&str>, _source: Option<&str>, _repo: &Path) -> (Option<String>, Option<String>) {
        (token.map(str::to_string), None)
    }
    fn prepare_fix(&self, _worker: &mut (), repo: &Path, _base: Option<&str>) -> Result<Option<Named>, String> {
        self.act(repo)
    }
    fn submit_fix_pr(&self, _worker: &mut (), repo: &Path, _token: Option<&str>, _base: Option<&str>) -> Result<Option<Named>, String> {
        self.act(repo)
    }
}

/// Keeps what the sweep shows of each repository, in the order shown.
#[derive(Default)]
struct Shown(Mutex<Vec<String>>);

impl SweepShown for Shown {
    fn started(&self, label: &str) {
        self.0.lock().expect("shown").push(format!("started {label}"));
    }
    fn finished(&self, label: &str, _tag: &str, _detail: &str, _block: &str) {
        self.0.lock().expect("shown").push(format!("finished {label}"));
    }
}

impl Progress for Shown {
    fn enabled(&self) -> bool {
        false
    }
    fn line(&self, _text: &str) {}
    fn target(&self, label: &str, index: usize, of: usize) {
        self.0.lock().expect("shown").push(format!("{index} of {of} {label}"));
    }
    fn start(&self, _steps: usize) {}
    fn swept(&self, _total: usize, work: &mut dyn FnMut(&dyn SweepShown)) {
        work(self);
    }
}

#[test]
fn two_repositories_are_acted_on_at_once_and_reported_in_the_order_they_were_named() {
    let meeting = Meeting::waiting(Duration::from_secs(10));
    let shown = Shown::default();
    let outcomes = fix_local(&meeting, &shown, &[], false, &[], 2, false).unwrap();
    assert_eq!(meeting.most_at_once.load(Ordering::SeqCst), 2);
    let repositories: Vec<&str> = outcomes.iter().map(|outcome| outcome.repository.as_str()).collect();
    assert_eq!(repositories, ["/work/first", "/work/second"]);
    let shown = shown.0.into_inner().expect("shown");
    let mut started = [&shown[..2], &shown[2..4]];
    started.sort();
    assert_eq!(started, [["1 of 2 /work/first", "started /work/first"], ["2 of 2 /work/second", "started /work/second"]]);
    assert_eq!(shown[4..], ["finished /work/second", "finished /work/first"]);
}

#[test]
fn one_worker_acts_on_one_repository_at_a_time() {
    let meeting = Meeting::waiting(Duration::from_millis(20));
    let outcomes = fix_local(&meeting, &Shown::default(), &[], false, &[], 1, false).unwrap();
    assert_eq!(meeting.most_at_once.load(Ordering::SeqCst), 1);
    assert_eq!(outcomes.len(), 2);
}
