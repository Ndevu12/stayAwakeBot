//! A repository with no working tree, read as main's scan reads one: the files HEAD holds, their
//! text and bytes, and what could not be read.

mod reading;

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use saw_platform::programs::git::history::GitRepo;
use saw_platform::programs::git::history::reads::{GITLINK_MODE, ObjectReads, SYMLINK_MODE};
use saw_platform::programs::git::{Git, Pass};
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::examiner::folder::Gaps;
use crate::policy::ScanOptions;

/// What is recorded when the files HEAD holds could not be listed.
const HEAD_FILES: &str = "the files of HEAD";

/// A file HEAD holds: its exact name and its object id.
#[derive(Debug, Clone)]
struct Stored {
    exact: SurrogateText,
    oid: String,
}

/// The files HEAD holds, by the name the matchers read them by, and each blob's size.
#[derive(Debug, Default)]
struct Held {
    listed: Vec<String>,
    by_name: HashMap<String, Vec<Stored>>,
    sizes: HashMap<String, u64>,
}

/// A repository with no working tree, read as main's scan reads one.
#[derive(Clone)]
pub struct StoredTree<'a> {
    root: PathBuf,
    git: &'a Git,
    pass: Option<&'a Pass>,
    within: Option<String>,
    max_file_bytes: i64,
    left_out: BTreeSet<String>,
    held: Rc<OnceCell<Held>>,
}

impl<'a> StoredTree<'a> {
    /// Name a repository to read. Takes its git folder, the git to ask, the pass the scan runs in,
    /// None for none, the folder under the root the reading is kept to, when one is named, and the
    /// scan's options. Returns the reading.
    pub fn new(root: &Path, git: &'a Git, pass: Option<&'a Pass>, within: Option<String>, options: &ScanOptions) -> StoredTree<'a> {
        StoredTree {
            root: root.to_path_buf(),
            git,
            pass,
            within,
            max_file_bytes: options.max_file_bytes,
            left_out: options.exclude_dirs.clone(),
            held: Rc::default(),
        }
    }

    /// List every file HEAD holds under the folder the reading is kept to. Takes where to record
    /// what could not be read. Returns their names.
    pub fn files(&self, gaps: &Gaps) -> Vec<String> {
        let prefix = self.within.as_deref().filter(|within| !within.is_empty()).map(|within| format!("{}/", within.trim_matches('/')));
        let held = self.held(gaps);
        match prefix {
            None => held.listed.clone(),
            Some(prefix) => held.listed.iter().filter(|name| **name == prefix[..prefix.len() - 1] || name.starts_with(&prefix)).cloned().collect(),
        }
    }

    /// Name a file exactly, every byte kept. Takes its name. Returns the exact name, or the name as
    /// given when HEAD holds no single file by it.
    pub fn exact_name(&self, name: &str) -> SurrogateText {
        match self.held.get().and_then(|held| held.by_name.get(name)).map(Vec::as_slice) {
            Some([stored]) => stored.exact.clone(),
            _ => SurrogateText::Text(name.to_string()),
        }
    }

    fn held(&self, gaps: &Gaps) -> &Held {
        self.held.get_or_init(|| self.load(gaps))
    }

    /// List the files HEAD holds, without submodules, links or files in a left-out folder, and ask
    /// their sizes. Takes where to record what could not be read. Returns them, none when the
    /// repository holds no commit or they could not be listed, which is recorded.
    fn load(&self, gaps: &Gaps) -> Held {
        let repo = GitRepo::new(&self.root, self.git, self.pass);
        match repo.holds_a_commit() {
            Some(true) => {}
            Some(false) => return Held::default(),
            None => return unlisted(gaps),
        }
        let Some(entries) = repo.entries_at("HEAD", None) else { return unlisted(gaps) };
        let mut held = Held::default();
        let mut oids = Vec::new();
        for (exact, entry) in entries {
            let name = exact.with_surrogates_replaced();
            if entry.mode == GITLINK_MODE || entry.mode == SYMLINK_MODE || self.in_a_left_out_folder(&name) {
                continue;
            }
            oids.push(entry.oid.clone());
            let alike = held.by_name.entry(name.clone()).or_default();
            if alike.is_empty() {
                held.listed.push(name);
            }
            alike.push(Stored { exact, oid: entry.oid });
        }
        let Some(sizes) = repo.blob_sizes(&oids) else { return unlisted(gaps) };
        held.sizes = sizes.into_iter().collect();
        held
    }

    fn in_a_left_out_folder(&self, name: &str) -> bool {
        let parts: Vec<&str> = name.split('/').collect();
        parts[..parts.len() - 1].iter().any(|part| self.left_out.contains(*part))
    }
}

fn unlisted(gaps: &Gaps) -> Held {
    gaps.record_unread(HEAD_FILES.to_string());
    Held::default()
}
