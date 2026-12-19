//! Produces each path's bytes in the form a move to a commit writes into the operator's working
//! tree: checked out in a repository saw makes over the operator's objects and attributes.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use saw_platform::sandbox::scratch::Scratch;

use crate::attributes::regular_file;
use crate::calls::{CHECKOUT_INDEX_TEMPORARY_IN_A_COPY, CONFIG_NOT_BARE_IN_A_COPY, CONFIG_WORKTREE_IN_A_COPY, INIT_BARE, READ_TREE_IN_A_COPY};
use crate::governed::{naming_the_index, succeeded};
use crate::history::GitRepo;
use crate::history::borrowed::layout;
use crate::working_tree::conversion::conversion_settings;
use crate::{Git, Request};

const NO_FILTER: &[u8] = b"* -filter\n";
const LARGEST_WRITTEN_FILE: u64 = 1 << 40;

/// Produce each path's bytes in the form a move to `commit` writes into `repo`'s working tree, the
/// commit read also from `also_objects`. None when git could not produce every one.
pub fn bytes_as_written(git: &Git, scratch: &Scratch, repo: &Path, commit: &str, paths: &[Vec<u8>], also_objects: &Path) -> Option<BTreeMap<Vec<u8>, Vec<u8>>> {
    if paths.is_empty() {
        return Some(BTreeMap::new());
    }
    let destination = scratch.new_dir("the files an update writes", None).ok()?;
    let store = scratch.new_dir("a borrowed object store", None).ok()?;
    let place = store.join("repo.git");
    let made = checked_out(git, repo, commit, paths, &destination, &place, also_objects);
    crate::disown(&place);
    let _ = fs::remove_dir_all(&store);
    let listed = made?;
    let mut found = BTreeMap::new();
    for record in listed.split(|byte| *byte == 0) {
        let Some(tab) = record.iter().position(|byte| *byte == b'\t') else { continue };
        let (temporary, path) = (&record[..tab], &record[tab + 1..]);
        if path.is_empty() {
            continue;
        }
        let data = regular_file(&destination.join(String::from_utf8_lossy(temporary).as_ref()), LARGEST_WRITTEN_FILE);
        found.insert(path.to_vec(), data?);
    }
    let _ = fs::remove_dir_all(&destination);
    let wanted: std::collections::BTreeSet<&Vec<u8>> = paths.iter().collect();
    (found.keys().collect::<std::collections::BTreeSet<_>>() == wanted).then_some(found)
}

/// Check the paths out of `commit` into `destination` through a repository made at `place`,
/// converted by the operator's settings. Gives git's listing, None when git could not.
fn checked_out(git: &Git, repo: &Path, commit: &str, paths: &[Vec<u8>], destination: &Path, place: &Path, also_objects: &Path) -> Option<Vec<u8>> {
    let (objects, _top, format) = layout(&GitRepo::new(repo, git, None)).ok()?;
    let shown = place.to_string_lossy();
    if !succeeded(git, &Request::new(None, INIT_BARE.with(&[&format, &shown]))) {
        return None;
    }
    crate::own(place);
    let listed: Vec<u8> = [objects.as_path(), also_objects].iter().flat_map(|store| [store.as_os_str().as_encoded_bytes(), b"\n"].concat()).collect();
    fs::create_dir_all(place.join("objects").join("info")).ok()?;
    fs::write(place.join("objects").join("info").join("alternates"), listed).ok()?;
    let own = regular_file(&objects.parent().unwrap_or(&objects).join("info").join("attributes"), 16 << 20).unwrap_or_default();
    fs::create_dir_all(place.join("info")).ok()?;
    fs::write(place.join("info").join("attributes"), [own.as_slice(), NO_FILTER].concat()).ok()?;
    let into = destination.to_string_lossy();
    if !succeeded(git, &Request::new(Some(place), CONFIG_NOT_BARE_IN_A_COPY.call())) || !succeeded(git, &Request::new(Some(place), CONFIG_WORKTREE_IN_A_COPY.with(&[&into]))) {
        return None;
    }
    let index = place.join("checkout.index");
    let env = naming_the_index(git, &index);
    let mut loaded = Request::new(Some(place), READ_TREE_IN_A_COPY.with(&[commit]));
    loaded.env = Some(&env);
    if !succeeded(git, &loaded) {
        return None;
    }
    let settings = conversion_settings(git, repo);
    let mut writing = Request::new(Some(place), CHECKOUT_INDEX_TEMPORARY_IN_A_COPY.call());
    writing.env = Some(&env);
    writing.saw_settings = Some(&settings);
    writing.stdin = Some(paths.iter().flat_map(|path| path.iter().copied().chain([0])).collect());
    let done = git.run(&writing).ok().filter(|done| done.succeeded())?;
    Some(done.stdout)
}
