//! Records what one run took out of a checkout's installed state, and says it in one note.

use std::collections::BTreeSet;
use std::path::PathBuf;

use saw_detect::dependencies::installed::layout::INSTALLED_DIR;

/// What one run did to one checkout's installed state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub unaccounted_packages: usize,
    pub removed_packages: usize,
    pub removed_lockfiles: Vec<PathBuf>,
    pub removed_builds: Vec<String>,
    pub copies: Option<PathBuf>,
    pub removed_strays: usize,
    pub removed_trees: usize,
    pub not_removed: Vec<PathBuf>,
    pub unreadable: Vec<PathBuf>,
    pub installed_tree_kept: Option<String>,
    pub installed_entries_kept: usize,
    pub operator_kept: Vec<String>,
    pub keep_unmatched: Vec<String>,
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
    pub fn note(&self) -> String {
        let mut bits = Vec::new();
        if self.removed_trees > 0 {
            bits.push(format!("removed {} installed tree(s)", self.removed_trees));
        }
        if self.removed_packages > 0 {
            bits.push(format!(
                "removed {} installed package(s)",
                self.removed_packages
            ));
        }
        if self.unaccounted_packages > 0 {
            bits.push(format!(
                "{} of them unaccounted for",
                self.unaccounted_packages
            ));
        }
        if self.removed_strays > 0 {
            bits.push(format!(
                "removed {} more entr(y/ies) nothing accounted for",
                self.removed_strays
            ));
        }
        if !self.removed_lockfiles.is_empty() {
            bits.push("removed the lockfile".to_string());
        }
        if !self.removed_builds.is_empty() {
            bits.push(format!("removed {}", self.removed_builds.join(", ")));
        }
        let left = [
            self.kept_note(),
            self.asked_note(),
            self.builds_note(),
            self.survived_note(),
        ];
        let kept = left
            .into_iter()
            .filter(|note| !note.is_empty())
            .collect::<Vec<_>>()
            .join("; ");
        if bits.is_empty() {
            return kept;
        }
        let mut done = format!(
            "{} — from your working tree now, not only on the branch; reinstall and rebuild to regenerate them",
            bits.join("; ")
        );
        if let Some(copies) = &self.copies {
            done = format!("{done}; copies in {}", copies.display());
        }
        if kept.is_empty() {
            done
        } else {
            format!("{done}. {kept}")
        }
    }

    /// Name what a removal was asked to take and did not, or nothing when everything went.
    pub fn survived_note(&self) -> String {
        let names: BTreeSet<String> = self
            .not_removed
            .iter()
            .chain(&self.unreadable)
            .map(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
            .collect();
        if names.is_empty() {
            String::new()
        } else {
            format!(
                "still there: {}",
                named(&names.into_iter().collect::<Vec<_>>())
            )
        }
    }

    /// Name the keep entries that named nothing here, or nothing when every entry named something.
    pub fn builds_note(&self) -> String {
        if self.keep_unmatched.is_empty() {
            return String::new();
        }
        format!(
            "keep_dirs entries that name nothing here: {}",
            named(&sorted(&self.keep_unmatched))
        )
    }

    /// Name what the operator asked to keep and this run left, or nothing when they asked for none.
    pub fn asked_note(&self) -> String {
        if self.operator_kept.is_empty() {
            return String::new();
        }
        format!(
            "left in place as you asked: {}",
            named(&sorted(&self.operator_kept))
        )
    }

    /// Name the installed tree that was not removed and why, or nothing when none was left.
    pub fn kept_note(&self) -> String {
        let Some(why) = &self.installed_tree_kept else {
            return String::new();
        };
        let what = if self.installed_entries_kept > 0 {
            format!(
                "{} entr(y/ies) under {INSTALLED_DIR}",
                self.installed_entries_kept
            )
        } else {
            format!("the {INSTALLED_DIR} directory")
        };
        format!(
            "{what} left in place — {why}. Reinstalling does not clear it; remove it yourself before you rebuild"
        )
    }
}

fn sorted(names: &[String]) -> Vec<String> {
    let mut names = names.to_vec();
    names.sort();
    names
}

/// Join the first three names, with how many more there are.
fn named(names: &[String]) -> String {
    let shown = names.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    if names.len() <= 3 {
        shown
    } else {
        format!("{shown} +{} more", names.len() - 3)
    }
}
