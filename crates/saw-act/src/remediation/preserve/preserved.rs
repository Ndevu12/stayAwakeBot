//! What a run put aside on the uncommitted-work branch, and how the operator is told.

/// The start of every uncommitted-work branch's name.
pub const BRANCH_PREFIX: &str = "saw/uncommitted-";
/// The largest file saved on the branch.
pub const MAX_SAVED_BYTES: u64 = 2_000_000;
/// Why no branch is made when no committer is set.
pub const NO_IDENTITY: &str = "no name and email are set for your commits — set them with `git config --global user.name \"Your Name\"` and `git config --global user.email you@example.com`, then run this again";
/// The message the branch's commit carries.
pub const MESSAGE: &str = "saw: the uncommitted working tree, after the cleanup\n\nWhat the working tree held that was not committed, as it stands once the payload has been removed. This branch is local and is never pushed.\n";

/// What a run put aside, what stopped it, and whether saw failed with work left to do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Preserved {
    pub branch: String,
    pub files: usize,
    pub reason: String,
    pub blocked: bool,
    pub withheld: usize,
    pub unsaved: usize,
    /// How many of the unsaved are staged and not on disk.
    pub unsaved_staged: usize,
    pub unread: usize,
}

impl Preserved {
    /// Describe what was put aside for the operator, empty when nothing was.
    pub fn note(&self) -> String {
        if !self.reason.is_empty() {
            return format!(
                "could not put your uncommitted work on a branch: {}",
                self.reason
            );
        }
        if self.branch.is_empty() {
            return String::new();
        }
        format!(
            "{} uncommitted file(s) saved on the local branch {} — it is never pushed{}",
            self.files,
            self.branch,
            self.withheld_note("; ")
        )
    }

    /// Give the counts that stayed out of the branch, led by a text.
    fn withheld_note(&self, lead: &str) -> String {
        let mut parts = Vec::new();
        if self.withheld > 0 {
            parts.push(format!(
                "{} file(s) saw named were kept out of it",
                self.withheld
            ));
        }
        let on_disk = self.unsaved.saturating_sub(self.unsaved_staged);
        if on_disk > 0 {
            parts.push(format!(
                "{on_disk} could not be put on the branch and stay on disk only"
            ));
        }
        if self.unsaved_staged > 0 {
            parts.push(format!(
                "{} staged file(s) could not be put on the branch and are still staged",
                self.unsaved_staged
            ));
        }
        if self.unread > 0 {
            parts.push(format!(
                "{} in directories saw does not read were left off it and stay on disk only",
                self.unread
            ));
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("{lead}{}", parts.join("; "))
        }
    }
}
