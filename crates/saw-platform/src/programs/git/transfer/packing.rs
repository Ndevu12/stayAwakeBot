//! Packs objects in a saw-owned repository and places the pack in another repository's objects,
//! the pack first and its index last.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::path::Path;

use crate::files::python_strerror;
use crate::programs::git::{Context, Git, Request};
use crate::sandbox::scratch::Scratch;
use crate::sandbox::write::{self, AtALink, Mode, WriteError};

const EMPTY_PACK_BYTES: u64 = 32;
const STAGING_PURPOSE: &str = "objects handed to the operator repository";
const NOT_PACKED: &str = "the new objects could not be packed";

/// The repositories a pack goes between: the saw-owned one and its objects, and the objects of the
/// operator's.
pub struct Stores<'a> {
    pub source: &'a Path,
    pub source_objects: &'a Path,
    pub operator_objects: &'a Path,
}

/// Pack the objects some revisions name in a saw-owned repository and place the pack in the
/// operator's objects. Takes the git handle, the run's scratch, the repositories and the revision
/// lines. Returns nothing, or why the objects were not placed.
pub fn pack_and_place(git: &Git, scratch: &Scratch, stores: &Stores, revisions: Vec<u8>) -> Result<(), String> {
    let staging = scratch
        .new_dir_on_filesystem_of(STAGING_PURPOSE, stores.source_objects)
        .map_err(|error| format!("{NOT_PACKED}: {}", python_strerror(&error)))?;
    let outcome = pack_into(git, stores, &staging, revisions);
    scratch.release_path(&staging);
    outcome
}

fn pack_into(git: &Git, stores: &Stores, staging: &Path, revisions: Vec<u8>) -> Result<(), String> {
    let source_packs = stores.source_objects.join("pack");
    let unfinished = temporary_packs(&source_packs);
    let base = staging.join("pack");
    let mut request = Request::new(Context::SawOwned, Some(stores.source), &["pack-objects", "--revs", "--local", "-q"]);
    request.args.push(base.to_string_lossy().into_owned());
    request.stdin = Some(revisions);
    let named = git.output(&request).ok().filter(|out| !out.is_empty());
    let Some(named) = named else {
        remove_temporary_packs(&source_packs, &unfinished);
        return Err(NOT_PACKED.into());
    };
    let name = format!("pack-{}", String::from_utf8_lossy(&named).trim());
    let (pack, index) = (staging.join(format!("{name}.pack")), staging.join(format!("{name}.idx")));
    if !(pack.is_file() && index.is_file()) {
        return Err(NOT_PACKED.into());
    }
    if fs::metadata(&pack).map(|found| found.len()).unwrap_or(0) <= EMPTY_PACK_BYTES {
        return Ok(());
    }
    let packs = stores.operator_objects.join("pack");
    write::make_folder(&packs, None)
        .and_then(|()| place(&pack, &packs))
        .and_then(|()| place(&index, &packs))
        .map_err(|error| format!("the new objects could not be written to {}: {error}", stores.operator_objects.display()))
}

fn place(file: &Path, folder: &Path) -> Result<(), WriteError> {
    let Some(name) = file.file_name() else { return Ok(()) };
    let destination = folder.join(name);
    if destination.exists() {
        return Ok(());
    }
    let mut source = File::open(file)?;
    write::write_with(&destination, Mode::Set(0o444), AtALink::Refuse, |written| io::copy(&mut source, written).map(|_| ()))
}

fn temporary_packs(folder: &Path) -> BTreeSet<String> {
    let Ok(entries) = fs::read_dir(folder) else { return BTreeSet::new() };
    entries
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("tmp_"))
        .collect()
}

fn remove_temporary_packs(folder: &Path, before: &BTreeSet<String>) {
    for name in temporary_packs(folder).difference(before) {
        let _ = fs::remove_file(folder.join(name));
    }
}
