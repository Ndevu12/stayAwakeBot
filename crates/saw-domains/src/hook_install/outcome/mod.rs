//! What `saw hook install`, `uninstall` and `repair` did at each place: its state, the place, the
//! kind of thing it was and the repository it was in.

mod folders_left;
mod lines;

use std::path::{Path, PathBuf};

pub use lines::{lines, DIM, OK, WARN};

pub const IN_PLACE: &str = "in place";
pub const NOTED: &str = "noted";
pub const UPDATED: &str = "updated";
pub const RESTORED: &str = "restored";
pub const REPAIRED: &str = "repaired";
pub const SET_ASIDE: &str = "set aside";
pub const PRESERVED: &str = "preserved";
pub const LEFT: &str = "left";
pub const CHAINED: &str = "chained";
pub const UNVERIFIED: &str = "could not verify";
pub const UNREAD: &str = "could not read";

/// The states that leave the hooks settled.
const SETTLED: [&str; 9] = [IN_PLACE, NOTED, UPDATED, RESTORED, REPAIRED, SET_ASIDE, PRESERVED, LEFT, CHAINED];

pub const WRITTEN: &str = "written";
pub const OUT_OF_DATE: &str = "out of date";
pub const PUT_BACK: &str = "put back";
pub const CHANGED: &str = "changed";
pub const NOT_SAWS: &str = "not saw's";
pub const BROKEN_LINK: &str = "broken link";
pub const YOURS_RUNS_AFTER: &str = "yours runs after saw's";
pub const REPOSITORYS_OWN: &str = "the repository's own";
pub const YOUR_PUSH_HOOK_KEPT: &str = "your push hook kept";
pub const RUNS_FROM_ELSEWHERE: &str = "runs hooks from elsewhere";
pub const HOOKS_FOLDER_UNKNOWN: &str = "hooks folder unknown";
pub const NOT_PUT_IN_PLACE: &str = "not put in place";
pub const SAVED_COPY_IN_THE_WAY: &str = "saved copy in the way";
pub const RECORD_NOT_WRITTEN: &str = "record not written";
pub const SETTINGS_NOT_SET: &str = "settings not set";
pub const SETTINGS_SWITCHED_OFF: &str = "settings switched off";
pub const HOOKS_FOLDER_REFUSED: &str = "hooks folder refused";
pub const STILL_IN_SETTINGS: &str = "still in settings";
pub const NOT_REWRITTEN: &str = "not rewritten";

/// One thing done, or not done, at one place, with the reason a folder was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub state: &'static str,
    pub path: PathBuf,
    pub kind: &'static str,
    pub repository: Option<PathBuf>,
    pub reason: &'static str,
}

impl Action {
    /// Record one thing done at a place outside any repository.
    pub fn new(state: &'static str, path: &Path, kind: &'static str) -> Action {
        Action { state, path: path.to_path_buf(), kind, repository: None, reason: "" }
    }

    /// Name the repository the thing was done in.
    pub fn in_repository(self, repository: &Path) -> Action {
        Action { repository: Some(repository.to_path_buf()), ..self }
    }

    /// Give the reason a folder was refused.
    pub fn because(self, reason: &'static str) -> Action {
        Action { reason, ..self }
    }

    /// Tell whether the thing done leaves the hooks settled.
    pub fn is_settled(&self) -> bool {
        SETTLED.contains(&self.state)
    }
}
