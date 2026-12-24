//! Tests what one of saw's git hooks learns of the check the other made, complete or out of time.

#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};

use saw_engine::ledger::hook_operations::{outcome_already_found, ran_out_of_time_already, record_outcome, remember_ran_out_of_time};
use saw_engine::records::Records;
use saw_git::{Folders, Git};
use saw_platform::sandbox::Isolated;
use saw_platform::sandbox::stores::Stores;

const RUN: &str = "commit:policy:event:git:run";
const AT: f64 = 1_000_000.0;

/// The checks saw's hooks made in a sandbox.
struct Checks {
    isolated: Isolated,
    git: Git,
    folder: PathBuf,
}

impl Checks {
    fn new(name: &str) -> Checks {
        let isolated = Isolated::new(name).unwrap();
        let folders = Folders { empty_hooks: isolated.folder("hooks").unwrap(), neutral: isolated.folder("neutral/dir").unwrap() };
        let git = Git::new(folders, isolated.sandbox().env().os_variables().clone());
        Checks { git, folder: isolated.sandbox().stores().records_folder(), isolated }
    }

    fn repository(&self, name: &str) -> PathBuf {
        fs::canonicalize(self.isolated.folder(name).unwrap()).unwrap()
    }

    fn kept(&self) -> (Records<'_>, Stores<'_>) {
        (Records::new(&self.folder, &self.git), self.isolated.sandbox().stores())
    }

    fn ran_out(&self, root: &Path, run: &str, now: f64) -> bool {
        let (records, stores) = self.kept();
        ran_out_of_time_already(&records, &stores, root, run, now)
    }

    fn outcome(&self, root: &Path) -> Option<u8> {
        let (records, stores) = self.kept();
        outcome_already_found(&records, &stores, root, RUN, AT + 1.0)
    }
}

#[test]
fn a_check_that_ran_out_of_time_is_no_outcome_of_a_complete_one() {
    let checks = Checks::new("hook-operations-ran-out");
    let (repository, another) = (checks.repository("repository"), checks.repository("another"));
    let (records, stores) = checks.kept();
    remember_ran_out_of_time(&records, &stores, &repository, RUN, AT);
    assert_eq!(checks.outcome(&repository), None);
    assert!(checks.ran_out(&repository, RUN, AT + 1.0));
    assert!(!checks.ran_out(&repository, "commit:policy:event:git:another run", AT + 1.0));
    assert!(!checks.ran_out(&another, RUN, AT + 1.0));
    assert!(!checks.ran_out(&repository, RUN, AT + 61.0) && !checks.ran_out(&repository, RUN, AT - 1.0));
}

#[test]
fn a_complete_check_did_not_run_out_of_time() {
    let checks = Checks::new("hook-operations-complete");
    let (repository, another) = (checks.repository("repository"), checks.repository("another"));
    let (records, stores) = checks.kept();
    remember_ran_out_of_time(&records, &stores, &another, RUN, AT);
    for status in [0, 1] {
        record_outcome(&records, &stores, &repository, RUN, status, AT);
        assert_eq!(checks.outcome(&repository), Some(status));
        assert!(!checks.ran_out(&repository, RUN, AT + 1.0) && checks.ran_out(&another, RUN, AT + 1.0));
    }
}
