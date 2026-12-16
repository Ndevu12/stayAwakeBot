//! Tests for a deadline that passes while a target is examined: what the matchers that ended found
//! is kept and judged, and the judgement says the examination ran out of time.

mod support {
    pub mod folder_readings;
}

use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use saw_detect::matchers::{MatchedFinding, Matcher, MatcherError, Target, finding_of};
use saw_detect::signatures::Signature;
use saw_engine::examiner::examine::examine;
use saw_engine::examiner::local::LocalTarget;
use saw_engine::examiner::matchers::MatcherSet;
use saw_engine::judge::{OUT_OF_TIME, judge};
use saw_engine::policy::{PolicyRequest, Switches, resolve};
use saw_model::judgement::Outcome;
use saw_platform::deadline::Deadline;
use saw_platform::sandbox::Isolated;
use support::folder_readings::{folder, options};

/// The longest the slow matcher runs, for a deadline that never stops it.
const LONGEST_SLOW_MATCHER: Duration = Duration::from_secs(60);

/// A matcher that finds each file at once.
struct Finding;

impl Matcher for Finding {
    fn handles(&self) -> &'static str {
        "content"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, signatures: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        Ok(target.files().into_iter().map(|file| MatchedFinding { finding: finding_of(&signatures[0], &file), matched_text: None }).collect())
    }
}

/// A matcher that reads until the target's deadline stops it, recording that it started.
struct Slow;

impl Matcher for Slow {
    fn handles(&self) -> &'static str {
        "filename"
    }

    fn partitionable(&self) -> bool {
        true
    }

    fn scan(&self, target: &dyn Target, _: &[Signature]) -> Result<Vec<MatchedFinding>, MatcherError> {
        target.record_unread("filename started".into());
        let started = Instant::now();
        while started.elapsed() < LONGEST_SLOW_MATCHER {
            target.deadline().stop_if_passed();
            thread::sleep(Duration::from_millis(10));
        }
        Ok(Vec::new())
    }
}

#[test]
fn what_the_matchers_found_before_the_deadline_is_judged_with_the_time_running_out() {
    let isolated = Isolated::new("examine-at-the-deadline").unwrap();
    let tree = isolated.folder("tree").unwrap();
    fs::write(tree.join("a.js"), "x").unwrap();
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let matchers = MatcherSet::new(vec![Box::new(Finding), Box::new(Slow)]);
    let target = LocalTarget::new(folder(&tree, 1000), &options(1000), PathBuf::from("/nonexistent-home"), None).until(Deadline::after_seconds(0.3));
    let started = Instant::now();
    let evidence = examine(&target, &matchers, policy.signatures());
    assert!(started.elapsed() < LONGEST_SLOW_MATCHER, "the slow matcher was never stopped");
    assert!(evidence.out_of_time);
    assert_eq!(evidence.by_matcher["content"].len(), 1);
    assert!(!evidence.by_matcher.contains_key("filename"));
    assert!(evidence.read_errors.is_empty(), "what the stopped matcher recorded is dropped: {:?}", evidence.read_errors);
    let judged = judge(evidence, policy.allowlist(), &policy.signatures().every_signature());
    assert_eq!(judged.findings().len(), 1);
    assert_eq!(judged.error().as_deref(), Some(OUT_OF_TIME));
    assert_ne!(judged.outcome(), Outcome::Clean);
}

#[test]
fn a_deadline_passed_before_the_examination_runs_no_matcher() {
    let isolated = Isolated::new("examine-past-the-deadline").unwrap();
    let tree = isolated.folder("tree").unwrap();
    fs::write(tree.join("a.js"), "x").unwrap();
    let config = isolated.file("saw.yml", b"{}\n").unwrap();
    let request = PolicyRequest { named_config: Some(&config), installed_with: None, working_folder: isolated.root(), acts_on: "the folder", switches: Switches::default() };
    let policy = resolve(&request).policy.unwrap();
    let deadline = Deadline::after_seconds(0.001);
    thread::sleep(Duration::from_millis(20));
    let target = LocalTarget::new(folder(&tree, 1000), &options(1000), PathBuf::from("/nonexistent-home"), None).until(deadline);
    let evidence = examine(&target, &MatcherSet::new(vec![Box::new(Finding), Box::new(Slow)]), policy.signatures());
    assert!(evidence.out_of_time);
    assert!(evidence.by_matcher.is_empty());
}
