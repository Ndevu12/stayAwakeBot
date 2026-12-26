//! Replays `git pull` in a copy the way git's own pull runs it: the fetch its run_fetch runs, then
//! what its cmd_pull does with what was fetched, each step a git command run in the copy.

mod messages;
pub mod reading;
mod run;
mod steps;
pub mod table;
pub mod values;
pub mod version;

use std::path::PathBuf;

use super::listings::SettingsSeen;
use crate::Git;
use table::GitVersion;

pub use messages::tracking_branch;

pub const UNLISTED: &str = "the pull gives an option git does not list";
pub const UNKNOWN_GIT_VERSION: &str = "the version of git could not be read";

/// The copy a pull replays in: its work tree, its git folder, its object format, the `-c` settings
/// each step after the fetch takes, and who each commit a step makes names.
#[derive(Debug, Clone)]
pub struct PullCopy {
    pub work: PathBuf,
    pub git_dir: PathBuf,
    pub object_format: String,
    pub settings: Vec<String>,
    pub identity: crate::commit_identity::CommitIdentity,
}

/// Whether a replayed pull finished, and what it wrote to its output and to its errors.
pub type Pulled = (bool, (String, String));

/// Why a replayed pull stopped early: git's pull stopped saying these lines, or a replay cannot
/// honour what it asks.
#[derive(Debug)]
enum Stop {
    Said(Vec<String>),
    NotHonoured(&'static str),
}

/// Stop the way git's pull stops, saying these lines.
fn said<const N: usize>(lines: [&str; N]) -> Stop {
    Stop::Said(lines.iter().map(|line| line.to_string()).collect())
}

/// Run a pull in a copy the way git's own pull runs, given the settings it sees and the version of
/// git: whether it finished with what it wrote, or what a replay cannot honour.
pub fn replay(git: &Git, copy: &PullCopy, args: &[String], seen: &SettingsSeen, version: Option<GitVersion>) -> Result<Pulled, String> {
    let Some(reading) = reading::read(args) else { return Ok((false, (String::new(), UNLISTED.to_string()))) };
    let Some(version) = version else { return Err(UNKNOWN_GIT_VERSION.into()) };
    let mut pull = run::Pull::new(git, copy, reading, seen, version, args);
    match pull.run() {
        Ok(pulled) => Ok(pulled),
        Err(Stop::Said(lines)) => Ok((false, pull.said(&lines))),
        Err(Stop::NotHonoured(kind)) => Err(kind.to_string()),
    }
}
