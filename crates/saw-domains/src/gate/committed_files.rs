//! Reads the workflows, and the definition of a local action one of them uses, that a commit stores.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

use saw_git::history::deliveries::commit_named;
use saw_git::history::GitRepo;
use saw_git::working_tree::listed_entries::{blob, tree_entries, Entries};
use saw_git::Git;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::posix_paths::{code_points, normalised};
use saw_utils::program_text::decoded_text;

use super::constants::WORKFLOW_DIR;
use super::local_files::ACTION_FILES;

const SUBMODULE: &str = "160000";

/// The files one revision stores, and the first of them git could not read.
pub struct CommittedFiles<'a> {
    git: &'a Git,
    repo: &'a Path,
    revision: &'a str,
    entries: Entries,
    unread: RefCell<Option<String>>,
}

impl<'a> CommittedFiles<'a> {
    /// List what a revision stores, nothing for one that names no commit. Gives what could not be
    /// read when git cannot list it.
    pub fn at(git: &'a Git, repo: &'a Path, revision: &'a str) -> Result<CommittedFiles<'a>, String> {
        let commit = commit_named(&GitRepo::new(repo, git, None), revision);
        let entries = if commit.is_empty() { Entries::new() } else { tree_entries(git, repo, &commit).ok_or_else(|| format!("the workflows on {revision}"))? };
        Ok(CommittedFiles { git, repo, revision, entries, unread: RefCell::new(None) })
    }

    /// Give the first file git could not read, named with its revision.
    pub fn unread(&self) -> Option<String> {
        self.unread.borrow().clone()
    }

    /// Read a stored file's text, empty for a path the revision does not store.
    fn text(&self, path: &SurrogateText) -> Result<String, String> {
        let Some((_, object)) = self.entries.get(path).and_then(|listed| listed.first()) else { return Ok(String::new()) };
        match blob(self.git, self.repo, object) {
            Some(bytes) => Ok(decoded_text(&bytes)),
            None => Err(self.missed(&path.with_surrogates_replaced())),
        }
    }

    fn missed(&self, path: &str) -> String {
        let missed = format!("{path} on {}", self.revision);
        self.unread.borrow_mut().get_or_insert_with(|| missed.clone());
        missed
    }

    /// Read each workflow that is not empty by its path, or name the one that could not be read.
    pub fn workflows(&self) -> Result<BTreeMap<SurrogateText, String>, String> {
        let folder = format!("{WORKFLOW_DIR}/");
        let mut workflows = BTreeMap::new();
        for path in self.entries.keys().filter(|path| path.view().starts_with(folder.as_str()) && (path.view().ends_with(".yml") || path.view().ends_with(".yaml"))) {
            let text = self.text(path)?;
            if !text.is_empty() {
                workflows.insert(path.clone(), text);
            }
        }
        Ok(workflows)
    }

    /// Read the definition of the local action a `uses: ./path` names, none when the revision stores none.
    pub fn local_action(&self, uses: &str) -> Result<Option<String>, String> {
        let folder = uses[2..].trim_matches('/');
        for name in ACTION_FILES {
            let path = normalised(&code_points(&if folder.is_empty() { name.to_string() } else { format!("{folder}/{name}") }));
            let path = SurrogateText::from_code_points(path);
            let shown = path.with_surrogates_replaced();
            if shown.starts_with("../") {
                return Ok(None);
            }
            if self.is_in_a_submodule(&shown) {
                return Err(self.missed(&shown));
            }
            let text = self.text(&path)?;
            if !text.is_empty() {
                return Ok(Some(text));
            }
        }
        Ok(None)
    }

    /// Tell whether a folder above a path is a submodule.
    fn is_in_a_submodule(&self, path: &str) -> bool {
        path.match_indices('/').any(|(at, _)| self.entries.get(&SurrogateText::from(&path[..at])).is_some_and(|listed| listed.iter().any(|(mode, _)| mode == SUBMODULE)))
    }
}
