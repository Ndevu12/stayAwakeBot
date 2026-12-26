//! Finds which paths an update changes on the way to a place, before the update and after it.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use saw_platform::files::{path_of_bytes, way_to};
use saw_platform::sandbox::paths::real_path;

use super::hooks::NamesAlike;
use super::settings::top_of;
use crate::Git;
use crate::governed::FileChange;
use crate::governed::written::{FILE_AND_LINK_MODES, read_blobs};
use crate::history::reads::SYMLINK_MODE;

/// The changes of an update, by path from the top of the working tree they land in.
pub struct Landing {
    pub top: PathBuf,
    names: NamesAlike,
    changed: Vec<Changed>,
    changed_paths: BTreeSet<String>,
    files_left: BTreeSet<String>,
    links: BTreeMap<String, Vec<(String, PathBuf)>>,
}

/// One changed path: as compared, as shown, and whether the update leaves a file or link there.
pub struct Changed {
    pub path: String,
    shown: String,
    pub leaves_a_file: bool,
}

/// The ways to places from the top of the working tree, before the update and after it.
#[derive(Default)]
pub struct Ways {
    met: BTreeSet<String>,
    ends: BTreeSet<String>,
}

impl Landing {
    /// Read the changes that land in `repo`, new files from `root`. None when git could not answer.
    pub fn of(git: &Git, repo: &Path, root: &Path, changes: &[FileChange]) -> Option<Landing> {
        let top = real_path(&top_of(git, repo)?);
        let names = NamesAlike::below(&top);
        let written = new_links(git, root, changes)?;
        let changed: Vec<Changed> = changes.iter().map(|change| {
            let shown = String::from_utf8_lossy(&change.path).into_owned();
            Changed { path: names.compared(Path::new(&shown)), shown, leaves_a_file: FILE_AND_LINK_MODES.contains(&change.mode.as_str()) }
        }).collect();
        let mut links: BTreeMap<String, Vec<(String, PathBuf)>> = BTreeMap::new();
        for (changed, change) in changed.iter().zip(changes) {
            if let Some(target) = written.get(&change.path) {
                links.entry(changed.path.clone()).or_default().push((changed.shown.clone(), target.clone()));
            }
        }
        let files_left = changed.iter().filter(|changed| changed.leaves_a_file).map(|changed| changed.path.clone()).collect();
        let changed_paths = changed.iter().map(|changed| changed.path.clone()).collect();
        Some(Landing { top, names, changed, changed_paths, files_left, links })
    }

    /// Write a path below the top the way changed paths are compared, None for one outside it.
    pub fn within(&self, at: &Path) -> Option<String> {
        self.names.rest_below(&self.top, at).map(|rest| self.compared(&rest))
    }

    /// Write where a way ends, empty for the top and for each folder that holds it.
    fn end_within(&self, end: &Path) -> Option<String> {
        self.within(end).or_else(|| self.names.rest_below(end, &self.top).map(|_| String::new()))
    }

    /// Write the named parts of a path the way changed paths are compared, each `.` and `..` left out.
    pub fn compared(&self, path: &Path) -> String {
        self.names.compared(Path::new(&named_parts(path)))
    }

    /// Read where the link the update writes at a place leads, the one of the very same name first.
    fn link_written(&self, rel: &str, at: &Path) -> Option<PathBuf> {
        let written = self.links.get(rel)?;
        let named = self.names.rest_below(&self.top, at).map(|rest| named_parts(&rest));
        written.iter().find(|(shown, _)| Some(shown) == named.as_ref()).or(written.first()).map(|(_, target)| target.clone())
    }

    /// Follow a place, whole or from the top, before the update and after it.
    pub fn ways_to(&self, place: &Path) -> Ways {
        let place = self.top.join(place);
        let as_it_is = |at: &Path| fs::read_link(at).ok();
        let as_left = |at: &Path| match self.within(at) {
            Some(rel) if self.links.contains_key(&rel) => self.link_written(&rel, at),
            Some(rel) if self.changes_at_or_below(&rel) => None,
            _ => as_it_is(at),
        };
        let mut ways = Ways::default();
        let targets: [&dyn Fn(&Path) -> Option<PathBuf>; 2] = [&as_it_is, &as_left];
        for target_of in targets {
            let passed = RefCell::new(Vec::new());
            let way = way_to(&place, &|at| {
                passed.borrow_mut().push(at.to_path_buf());
                target_of(at)
            });
            let Some(way) = way else { continue };
            ways.met.extend(way.links.iter().filter_map(|at| self.within(at)));
            ways.met.extend(passed.into_inner().iter().filter(|at| self.becomes_a_file(at)).filter_map(|at| self.within(at)));
            ways.ends.extend(self.end_within(&way.end));
        }
        ways
    }

    /// Tell whether the update changes a path, or leaves a file below it.
    fn changes_at_or_below(&self, rel: &str) -> bool {
        let below = format!("{rel}/");
        self.changed_paths.contains(rel) || self.files_left.range(below.clone()..).next().is_some_and(|next| next.starts_with(&below))
    }

    /// Tell whether the update leaves a file or link where a folder is.
    fn becomes_a_file(&self, at: &Path) -> bool {
        self.within(at).is_some_and(|rel| self.files_left.contains(&rel)) && fs::symlink_metadata(at).is_ok_and(|found| found.is_dir())
    }

    /// List the links the update writes, each by its place.
    pub fn links_written(&self) -> impl Iterator<Item = PathBuf> {
        self.changed.iter().filter(|changed| self.links.contains_key(&changed.path)).map(|changed| self.top.join(&changed.shown))
    }

    /// Name each changed path a test picks.
    pub fn picked(&self, picks: &dyn Fn(&Changed) -> bool) -> Vec<String> {
        self.changed.iter().filter(|changed| picks(changed)).map(|changed| changed.shown.clone()).collect()
    }
}

impl Ways {
    /// Add the ways to other places.
    pub fn and(mut self, other: Ways) -> Ways {
        self.met.extend(other.met);
        self.ends.extend(other.ends);
        self
    }

    /// Tell whether a path is a link met on a way, or where a way ends.
    pub fn go_through(&self, rel: &str) -> bool {
        self.met.contains(rel) || self.ends.contains(rel)
    }

    /// Tell whether a path is below where a way ends.
    pub fn hold(&self, rel: &str) -> bool {
        self.ends.iter().any(|end| end.is_empty() || rel.strip_prefix(end.as_str()).is_some_and(|rest| rest.starts_with(['/', std::path::MAIN_SEPARATOR])))
    }
}

/// Write the named parts of a path with `/` between them.
fn named_parts(path: &Path) -> String {
    let parts = path.components().filter_map(|part| match part {
        Component::Normal(name) => Some(name.to_string_lossy()),
        _ => None,
    });
    parts.collect::<Vec<_>>().join("/")
}

/// Read where each link the update writes leads, by its path, None when git could not.
fn new_links(git: &Git, root: &Path, changes: &[FileChange]) -> Option<BTreeMap<Vec<u8>, PathBuf>> {
    let links: Vec<&FileChange> = changes.iter().filter(|change| change.mode == SYMLINK_MODE).collect();
    if links.is_empty() {
        return Some(BTreeMap::new());
    }
    let targets = read_blobs(git, root, &links.iter().map(|link| link.blob.clone()).collect::<Vec<_>>());
    links.into_iter().map(|link| Some((link.path.clone(), path_of_bytes(targets.get(&link.blob)?)?))).collect()
}
