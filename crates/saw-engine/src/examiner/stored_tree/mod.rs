//! A repository with no working tree, read as main's scan reads one: the files HEAD holds, their
//! text and bytes, and what could not be read.

mod opened;
mod reading;

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use saw_git::history::GitRepo;
use saw_git::history::reads::{GITLINK_MODE, ObjectReads, SYMLINK_MODE};
use saw_git::{Git, Pass};
use saw_detect::matchers::FilePath;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::examiner::folder::Gaps;
use crate::policy::{Coverage, ScanOptions};
use opened::Opened;

/// What is recorded when the files HEAD holds could not be listed.
const HEAD_FILES: &str = "the files of HEAD";

/// The most bytes of named files read by one git process and kept.
const MOST_BYTES_KEPT: u64 = 1 << 26;

/// The files HEAD holds, each name with its blob's object id, and each blob's size.
#[derive(Debug, Default)]
struct Held {
    listed: Vec<FilePath>,
    by_name: HashMap<FilePath, String>,
    sizes: HashMap<String, u64>,
}

/// A repository with no working tree, read as main's scan reads one.
#[derive(Clone)]
pub struct StoredTree<'a> {
    root: PathBuf,
    git: &'a Git,
    pass: Option<&'a Pass>,
    within: Option<SurrogateText>,
    max_file_bytes: i64,
    left_out: BTreeSet<String>,
    held: Rc<OnceCell<Held>>,
    given: Option<Rc<Vec<(FilePath, String)>>>,
    kept: Rc<OnceCell<BTreeMap<String, Vec<u8>>>>,
}

impl<'a> StoredTree<'a> {
    /// Name a repository to read. Takes its git folder, the git to ask, the pass the scan runs in,
    /// None for none, the folder under the root the reading is kept to, when one is named, and the
    /// scan's options. Returns the reading.
    pub fn new(root: &Path, git: &'a Git, pass: Option<&'a Pass>, within: Option<SurrogateText>, options: &ScanOptions) -> StoredTree<'a> {
        StoredTree {
            root: root.to_path_buf(),
            git,
            pass,
            within,
            max_file_bytes: options.max_file_bytes,
            left_out: Coverage::committed_left_out(options),
            held: Rc::default(),
            given: None,
            kept: Rc::default(),
        }
    }

    /// Read some files of a repository from the blobs git holds for them, each named with its blob's object id.
    pub fn of_files(root: &Path, git: &'a Git, pass: Option<&'a Pass>, files: Vec<(FilePath, String)>, options: &ScanOptions) -> StoredTree<'a> {
        StoredTree { given: Some(Rc::new(files)), ..StoredTree::new(root, git, pass, None, options) }
    }

    /// List every file HEAD holds under the folder the reading is kept to, recording what could not be read.
    pub fn files(&self, gaps: &Gaps) -> Vec<FilePath> {
        let held = self.held(gaps);
        let Some(within) = self.within.as_ref().map(SurrogateText::code_points).filter(|within| !within.is_empty()) else { return held.listed.clone() };
        let slash = u32::from('/');
        let start = within.iter().position(|point| *point != slash).unwrap_or(within.len());
        let end = within.iter().rposition(|point| *point != slash).map_or(start, |last| last + 1);
        let folder = &within[start..end];
        let under = |name: &FilePath| {
            let points = name.exact().code_points();
            points == folder || (points.starts_with(folder) && points.get(folder.len()) == Some(&slash))
        };
        held.listed.iter().filter(|name| under(name)).cloned().collect()
    }

    /// Give the content of the named files one git process read, by object id: none for a tree that names no files.
    fn read_at_once(&self) -> &BTreeMap<String, Vec<u8>> {
        self.kept.get_or_init(|| {
            let wanted: Vec<String> = self.given.iter().flat_map(|given| given.iter().map(|(_, oid)| oid.clone())).collect();
            let largest = u64::try_from(self.max_file_bytes).unwrap_or(0);
            if wanted.is_empty() { BTreeMap::new() } else { GitRepo::new(&self.root, self.git, self.pass).read_blobs(&wanted, largest, MOST_BYTES_KEPT) }
        })
    }

    fn held(&self, gaps: &Gaps) -> &Held {
        self.held.get_or_init(|| self.load(gaps))
    }

    /// List the files HEAD holds, without submodules, links or files in a left-out folder, and ask
    /// their sizes. Takes where to record what could not be read. Returns them, none when the
    /// repository holds no commit or they could not be listed, which is recorded.
    fn load(&self, gaps: &Gaps) -> Held {
        let repo = GitRepo::new(&self.root, self.git, self.pass);
        if let Some(given) = &self.given {
            let sizes = repo.blob_sizes(&given.iter().map(|(_, oid)| oid.clone()).collect::<Vec<_>>()).unwrap_or_default();
            return Held { listed: given.iter().map(|(name, _)| name.clone()).collect(), by_name: given.iter().cloned().collect(), sizes: sizes.into_iter().collect() };
        }
        match repo.holds_a_commit() {
            Some(true) => {}
            Some(false) => return Held::default(),
            None => return unlisted(gaps),
        }
        let Some(entries) = repo.entries_at("HEAD", None) else { return unlisted(gaps) };
        let mut held = Held::default();
        let mut oids = Vec::new();
        for (exact, entry) in entries {
            let name = FilePath::new(exact);
            if entry.mode == GITLINK_MODE || entry.mode == SYMLINK_MODE || self.in_a_left_out_folder(&name) {
                continue;
            }
            oids.push(entry.oid.clone());
            if held.by_name.insert(name.clone(), entry.oid).is_none() {
                held.listed.push(name);
            }
        }
        let Some(sizes) = repo.blob_sizes(&oids) else { return unlisted(gaps) };
        held.sizes = sizes.into_iter().collect();
        held
    }

    fn in_a_left_out_folder(&self, name: &FilePath) -> bool {
        let parts = name.exact().view().split_where(|point| point == u32::from('/'));
        parts[..parts.len() - 1].iter().any(|part| self.left_out.iter().any(|left_out| part.is(left_out)))
    }
}

fn unlisted(gaps: &Gaps) -> Held {
    gaps.record_unread(HEAD_FILES.to_string());
    Held::default()
}
