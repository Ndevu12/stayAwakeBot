//! The places outside a repository a link can lead back in from: the folder it lies in, under each name its checkouts have.

use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::ffi::OsStr;

use saw_platform::files::path_text;
use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::GitRepo;
use super::folders::folded;
use crate::calls::REMOTE_ORIGIN_URL;
use crate::working_tree_top::working_tree_of;
use crate::write::checkouts::checkouts;

/// The folder a program was started in, by the names Linux gives it.
const STARTED_IN: [&[&[u8]]; 2] = [&[b"proc", b"self", b"cwd"], &[b"proc", b"thread-self", b"cwd"]];

/// The names of the folders down to the one a repository lies in, and the names of the repository's own folder.
struct Around {
    above: Vec<Vec<u8>>,
    called: BTreeSet<String>,
}

/// What lies around a repository, read from git once a link leaves it.
pub(super) struct PlacesOutside<'r> {
    repository: &'r GitRepo<'r>,
    around: OnceCell<Option<Around>>,
}

impl<'r> PlacesOutside<'r> {
    pub(super) fn new(repository: &'r GitRepo<'r>) -> PlacesOutside<'r> {
        PlacesOutside { repository, around: OnceCell::new() }
    }

    fn around(&self) -> Option<&Around> {
        self.around.get_or_init(|| self.repository.around()).as_ref()
    }

    /// Give the names of the folders down to the one the repository lies in, None for a repository without a working tree.
    pub(super) fn above_the_repository(&self) -> Option<Vec<Vec<u8>>> {
        self.around().map(|around| around.above.clone())
    }

    /// Tell whether a folder outside, by the names down to it, is the repository in one of its checkouts.
    pub(super) fn is_the_repository(&self, names: &[Vec<u8>]) -> bool {
        let same = |one: &[u8], other: &[u8]| folded(&decoded(one)) == folded(&decoded(other));
        let started_in = STARTED_IN.iter().any(|place| place.len() == names.len() && place.iter().zip(names).all(|(one, other)| *one == other.as_slice()));
        started_in
            || self.around().zip(names.split_last()).is_some_and(|(around, (last, above))| {
                around.above.len() == above.len() && around.above.iter().zip(above).all(|(one, other)| same(one, other)) && around.called.contains(&folded(&decoded(last)))
            })
    }
}

impl GitRepo<'_> {
    /// Read where the repository lies, and the names of its checkouts' folders and of a clone from its address.
    fn around(&self) -> Option<Around> {
        let top = encoded(&path_text(&working_tree_of(self.git, &self.repo)?))?;
        let mut names: Vec<Vec<u8>> = top.split(|byte| *byte == b'/').filter(|name| !name.is_empty()).map(<[u8]>::to_vec).collect();
        let own = names.pop()?;
        let others = checkouts(self.git, &self.repo).unwrap_or_default();
        let others = others.iter().filter_map(|(checkout, _)| checkout.worktree.file_name().map(called));
        let cloned = self.listing(REMOTE_ORIGIN_URL.call(), Vec::new()).and_then(|address| name_of_a_clone(&address));
        Some(Around { above: names, called: others.chain(cloned).chain([folded(&decoded(&own))]).collect() })
    }
}

fn called(name: &OsStr) -> String {
    folded(&path_text(name.as_ref()))
}

/// Give the name git gives the folder of a clone from an address.
fn name_of_a_clone(address: &[u8]) -> Option<String> {
    let address: SurrogateText = decoded(address.trim_ascii());
    let address = address.with_surrogates_replaced();
    let address = address.trim_end_matches('/').trim_end_matches("/.git");
    let name = address.rsplit(['/', ':']).next()?.trim_end_matches(".git");
    (!name.is_empty()).then(|| folded(&SurrogateText::from(name)))
}
