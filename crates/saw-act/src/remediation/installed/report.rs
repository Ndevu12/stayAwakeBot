//! Records what one run took out of a checkout's installed state, and says it in one note.

use std::collections::BTreeSet;
use std::path::PathBuf;

use saw_detect::dependencies::installed::layout::INSTALLED_DIR;
use saw_platform::files::path_text;
use saw_utils::encodings::surrogate_text::{SurrogateText, SurrogateTextBuilder, joined};

/// What one run did to one checkout's installed state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub unaccounted_packages: usize,
    pub removed_packages: usize,
    pub removed_lockfiles: Vec<PathBuf>,
    /// Whether one of them lay in the checkout itself, not only in a copy of it.
    pub removed_a_lockfile_of_the_checkout: bool,
    pub removed_builds: Vec<String>,
    pub copies: Option<PathBuf>,
    pub removed_strays: usize,
    pub removed_trees: usize,
    pub not_removed: Vec<PathBuf>,
    pub behind_a_link: Vec<SurrogateText>,
    pub unreadable: Vec<PathBuf>,
    pub installed_tree_kept: Option<String>,
    pub installed_entries_kept: usize,
    pub operator_kept: Vec<SurrogateText>,
    pub keep_unmatched: Vec<SurrogateText>,
}

impl Report {
    /// Tell whether this run took anything out of the checkout.
    pub fn acted(&self) -> bool {
        self.removed_trees > 0
            || self.removed_packages > 0
            || self.removed_strays > 0
            || !self.removed_lockfiles.is_empty()
            || !self.removed_builds.is_empty()
    }

    /// Say what this did to the live checkout, what it left alone and where the copies went.
    pub fn note(&self) -> SurrogateText {
        let mut bits = Vec::new();
        if self.removed_trees > 0 {
            bits.push(format!("removed {} installed tree(s)", self.removed_trees));
        }
        if self.removed_packages > 0 {
            bits.push(format!("removed {} installed package(s)", self.removed_packages));
        }
        if self.unaccounted_packages > 0 {
            bits.push(format!("{} of them unaccounted for", self.unaccounted_packages));
        }
        if self.removed_strays > 0 {
            bits.push(format!("removed {} more entr(y/ies) nothing accounted for", self.removed_strays));
        }
        if self.removed_a_lockfile_of_the_checkout {
            bits.push("removed the lockfile".to_string());
        }
        if !self.removed_builds.is_empty() {
            bits.push(format!("removed {}", self.removed_builds.join(", ")));
        }
        let left = [SurrogateText::from(self.kept_note()), self.asked_note(), self.builds_note(), self.survived_note(), self.linked_note()];
        let kept: Vec<SurrogateText> = left.into_iter().filter(|note| !note.view().is_empty()).collect();
        if bits.is_empty() {
            return joined(kept.iter().map(SurrogateText::view), "; ");
        }
        let mut done = SurrogateTextBuilder::default();
        done.push_str(&bits.join("; "));
        done.push_str(" — from your working tree now, not only on the branch; reinstall and rebuild to regenerate them");
        if let Some(copies) = &self.copies {
            done.push_str("; copies in ");
            done.push_view(path_text(copies).view());
        }
        if !kept.is_empty() {
            done.push_str(". ");
            done.push_view(joined(kept.iter().map(SurrogateText::view), "; ").view());
        }
        done.finish()
    }

    /// Name what a removal was asked to take and did not, or nothing when everything went.
    pub fn survived_note(&self) -> SurrogateText {
        let names: BTreeSet<SurrogateText> =
            self.not_removed.iter().chain(&self.unreadable).map(|path| path_text(path.file_name().unwrap_or_default().as_ref())).collect();
        prefixed("still there: ", &names.into_iter().collect::<Vec<_>>())
    }

    /// Name what a removal left behind a link, or nothing when there was none.
    pub fn linked_note(&self) -> SurrogateText {
        prefixed("left for you to check, because it is reached through a link: ", &sorted(&self.behind_a_link))
    }

    /// Name the keep entries that named nothing here, or nothing when every entry named something.
    pub fn builds_note(&self) -> SurrogateText {
        prefixed("keep_dirs entries that name nothing here: ", &sorted(&self.keep_unmatched))
    }

    /// Name what the operator asked to keep and this run left, or nothing when they asked for none.
    pub fn asked_note(&self) -> SurrogateText {
        prefixed("left in place as you asked: ", &sorted(&self.operator_kept))
    }

    /// Name the installed tree that was not removed and why, or nothing when none was left.
    pub fn kept_note(&self) -> String {
        let Some(why) = &self.installed_tree_kept else { return String::new() };
        let what = if self.installed_entries_kept > 0 {
            format!("{} entr(y/ies) under {INSTALLED_DIR}", self.installed_entries_kept)
        } else {
            format!("the {INSTALLED_DIR} directory")
        };
        format!("{what} left in place — {why}. Reinstalling does not clear it; remove it yourself before you rebuild")
    }
}

fn sorted(names: &[SurrogateText]) -> Vec<SurrogateText> {
    let mut names = names.to_vec();
    names.sort();
    names
}

/// Write a lead and the first three names with how many more there are, or nothing for no names.
fn prefixed(lead: &str, names: &[SurrogateText]) -> SurrogateText {
    if names.is_empty() {
        return SurrogateText::from("");
    }
    let mut out = SurrogateTextBuilder::default();
    out.push_str(lead);
    out.push_view(joined(names.iter().take(3).map(SurrogateText::view), ", ").view());
    if names.len() > 3 {
        out.push_str(&format!(" +{} more", names.len() - 3));
    }
    out.finish()
}
