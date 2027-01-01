//! Scans GitHub repositories: each cloned into a folder of the run, scanned under its slug like a
//! local repository, and its clone removed after the scan.

use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::Path;

use saw_platform::worker_pool::Work;

use super::concurrent::{ConcurrentRun, Worker};
use super::remote_cloning::RemoteCloning;
use super::run::{TargetScan, unscanned};
use crate::planner::PlannedTarget;

/// The source a remote target's result names.
pub const REMOTE_SOURCE: &str = "remote";

/// The error of a repository no transport could clone.
pub const CLONE_FAILED: &str = "clone failed";

/// What a history read of a remote repository says when its pull-request heads could not be fetched.
pub const PULL_HEADS_NOT_READ: &str = "The pull-request heads of this repository could not be fetched. The history read covers its branches, tags and earlier commits.";

/// What a remote target's folder in the run is for.
const CLONE_PURPOSE: &str = "a remote scan";

/// The folder inside it the clone is made in.
const CLONE_FOLDER: &str = "repo";

/// What every remote target of one run is cloned and scanned with.
pub struct RemoteRun<'a> {
    pub workers: ConcurrentRun<'a>,
    pub cloner: &'a dyn RemoteCloning,
    /// How many commits the clone of each repository fetches.
    pub depths: HashMap<String, i64>,
    /// Whether each repository is cloned whole, with its pull-request heads.
    pub clones_whole: bool,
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
        let scanned = match self.cloned(slug, &clone) {
            Some(notes) => {
                let planned = PlannedTarget::cloned_by_saw(clone, slug);
                catch_unwind(AssertUnwindSafe(|| self.workers.scan_as(worker, &planned, &slug.into()))).map(|mut scan| {
                    scan.result.notes.extend(notes.into_iter().map(Into::into));
                    scan
                })
            }
            None => Ok(TargetScan { result: unscanned(slug.into(), CLONE_FAILED.to_string()), stopped: None, warnings: Vec::new() }),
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

impl RemoteRun<'_> {
    /// Clones a repository the way the run reads it, giving the notes on what the clone left out.
    /// Gives none when no clone succeeded.
    fn cloned(&self, slug: &str, clone: &Path) -> Option<Vec<&'static str>> {
        if !self.clones_whole {
            return self.cloner.clone_last_commits(slug, self.depths[slug], clone).then(Vec::new);
        }
        let whole = self.cloner.clone_whole_with_pull_heads(slug, clone)?;
        Some(if whole.pull_heads_read { Vec::new() } else { vec![PULL_HEADS_NOT_READ] })
    }
}

/// Mark a target's scan as one of a remote repository.
fn from_remote(mut scan: TargetScan) -> TargetScan {
    scan.result.source = REMOTE_SOURCE.to_string();
    scan
}
