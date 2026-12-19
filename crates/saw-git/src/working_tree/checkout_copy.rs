//! Checks the paths of a commit out through a repository saw makes over the operator's objects and
//! attributes, converted by the operator's line-ending settings.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use saw_platform::sandbox::scratch::Scratch;

use crate::attributes::regular_file;
use crate::calls::{CHECKOUT_INDEX_IN_A_COPY, CHECKOUT_INDEX_TEMPORARY_IN_A_COPY, CONFIG_NOT_BARE_IN_A_COPY, CONFIG_WORKTREE_IN_A_COPY, INIT_BARE, READ_TREE_IN_A_COPY};
use crate::governed::{naming_the_index, succeeded};
use crate::history::GitRepo;
use crate::history::borrowed::layout;
use crate::saw_settings::SawSettings;
use crate::working_tree::conversion::{NO_FILTER, conversion_settings};
use crate::{Git, Request};

const MOST_ATTRIBUTES_BYTES: u64 = 16 << 20;

/// A repository saw made to write a commit's files into a folder, removed when dropped.
pub(crate) struct CopyCheckout<'a> {
    git: &'a Git,
    store: PathBuf,
    place: PathBuf,
    env: BTreeMap<OsString, OsString>,
    settings: SawSettings,
}

impl<'a> CopyCheckout<'a> {
    /// Make the repository over `repo`'s objects, and `also_objects` when given, with `commit` in
    /// its index and `destination` as its working tree. None when git could not make it.
    pub(crate) fn open(git: &'a Git, scratch: &Scratch, repo: &Path, commit: &str, destination: &Path, also_objects: Option<&Path>) -> Option<CopyCheckout<'a>> {
        let store = scratch.new_dir("a borrowed object store", None).ok()?;
        let place = store.join("repo.git");
        let index = place.join("checkout.index");
        let made = CopyCheckout { git, env: naming_the_index(git, &index), settings: conversion_settings(git, repo), store, place };
        made.prepared(repo, commit, destination, also_objects).then_some(made)
    }

    fn prepared(&self, repo: &Path, commit: &str, destination: &Path, also_objects: Option<&Path>) -> bool {
        let (git, place) = (self.git, self.place.as_path());
        let Ok((objects, _top, format)) = layout(&GitRepo::new(repo, git, None)) else { return false };
        if !succeeded(git, &Request::new(None, INIT_BARE.with_bytes(&[format.as_bytes(), place.as_os_str().as_encoded_bytes()]))) {
            return false;
        }
        crate::own(place);
        let stores = std::iter::once(objects.as_path()).chain(also_objects);
        let listed: Vec<u8> = stores.flat_map(|store| [store.as_os_str().as_encoded_bytes(), b"\n"].concat()).collect();
        let own = regular_file(&objects.parent().unwrap_or(&objects).join("info").join("attributes"), MOST_ATTRIBUTES_BYTES).unwrap_or_default();
        let written = fs::create_dir_all(place.join("objects").join("info"))
            .and_then(|()| fs::write(place.join("objects").join("info").join("alternates"), listed))
            .and_then(|()| fs::create_dir_all(place.join("info")))
            .and_then(|()| fs::write(place.join("info").join("attributes"), [own.as_slice(), NO_FILTER].concat()));
        if written.is_err() {
            return false;
        }
        let into = destination.as_os_str().as_encoded_bytes();
        if !succeeded(git, &Request::new(Some(place), CONFIG_NOT_BARE_IN_A_COPY.call())) || !succeeded(git, &Request::new(Some(place), CONFIG_WORKTREE_IN_A_COPY.with_bytes(&[into]))) {
            return false;
        }
        let mut loaded = Request::new(Some(place), READ_TREE_IN_A_COPY.with(&[commit]));
        loaded.env = Some(&self.env);
        succeeded(git, &loaded)
    }

    /// Write the paths into the working tree, each to a temporary name there when asked. Gives
    /// git's listing, None when git could not write every one.
    pub(crate) fn write(&self, paths: &[Vec<u8>], to_temporary_files: bool) -> Option<Vec<u8>> {
        let call = if to_temporary_files { CHECKOUT_INDEX_TEMPORARY_IN_A_COPY.call() } else { CHECKOUT_INDEX_IN_A_COPY.call() };
        let mut writing = Request::new(Some(&self.place), call);
        writing.env = Some(&self.env);
        writing.saw_settings = Some(&self.settings);
        writing.stdin = Some(paths.iter().flat_map(|path| path.iter().copied().chain([0])).collect());
        let done = self.git.run(&writing).ok().filter(|done| done.succeeded())?;
        Some(done.stdout)
    }
}

impl Drop for CopyCheckout<'_> {
    fn drop(&mut self) {
        crate::disown(&self.place);
        let _ = fs::remove_dir_all(&self.store);
    }
}
