//! Scans GitHub repositories: each cloned into a folder of the run, scanned under its slug like a
//! local repository, and its clone removed after the scan.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

use saw_git::remote::GithubCloner;
use saw_platform::worker_pool::Work;

use super::concurrent::{ConcurrentRun, Worker};
use super::run::{TargetScan, unscanned};
use crate::planner::PlannedTarget;

/// The source a remote target's result names.
pub const REMOTE_SOURCE: &str = "remote";

/// The error of a repository no transport could clone.
pub const CLONE_FAILED: &str = "clone failed";

/// What a remote target's folder in the run is for.
const CLONE_PURPOSE: &str = "a remote scan";

/// The folder inside it the clone is made in.
const CLONE_FOLDER: &str = "repo";

/// What every remote target of one run is cloned and scanned with.
pub struct RemoteRun<'a> {
    pub workers: ConcurrentRun<'a>,
    pub cloner: &'a GithubCloner<'a>,
    /// How many commits the clone of each repository fetches.
    pub depths: HashMap<String, i64>,
}

impl Work<String> for RemoteRun<'_> {
    type State = Option<Worker>;
    type Value = TargetScan;

    fn state(&self) -> Option<Worker> {
        self.workers.state()
    }

    fn run(&self, worker: &mut Option<Worker>, slug: &String) -> TargetScan {
        let scratch = self.workers.scratch;
        let folder = match scratch.new_dir(CLONE_PURPOSE, None) {
            Ok(folder) => folder,
            Err(error) => return self.stopped(slug, Some(error.to_string())),
        };
        let clone = folder.join(CLONE_FOLDER);
        let scanned = if self.cloner.clone_into(slug, self.depths[slug], &clone) {
            let planned = PlannedTarget::cloned_by_saw(clone, slug);
            catch_unwind(AssertUnwindSafe(|| self.workers.scan_as(worker, &planned, &slug.into())))
        } else {
            Ok(TargetScan { result: unscanned(slug.into(), CLONE_FAILED.to_string()), stopped: None, warnings: Vec::new() })
        };
        scratch.release_path(&folder);
        match scanned {
            Ok(scan) => from_remote(scan),
            Err(carried) => resume_unwind(carried),
        }
    }

    fn stopped(&self, slug: &String, why: Option<String>) -> TargetScan {
        from_remote(TargetScan::failed(slug.into(), why))
    }

    fn past_deadline(&self, slug: &String) -> TargetScan {
        from_remote(TargetScan::past_deadline(slug.into()))
    }
}

/// Mark a target's scan as one of a remote repository.
fn from_remote(mut scan: TargetScan) -> TargetScan {
    scan.result.source = REMOTE_SOURCE.to_string();
    scan
}
