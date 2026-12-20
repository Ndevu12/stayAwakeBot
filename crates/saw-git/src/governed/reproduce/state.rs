//! Carries a command's repository into its copy: borrowed objects, attributes, operation state,
//! refs, ref logs and HEAD.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::super::command::ReplayedCommand;
use super::super::listings::refs_listed;
use super::super::locate::Location;
use super::super::{LARGEST_STATE_FILE, PSEUDO_REFS, STATE_FILES, STATE_FOLDERS, fed, state_bytes, succeeded, text_of};
use super::{REFS_NOT_COPIED, in_the_commands_repository};
use crate::attributes::{MOST_ATTRIBUTES_BYTES, carried, regular_file};
use crate::calls::{
    FOR_EACH_REF_IDS_NAMES_AND_TARGETS, LS_FILES, REV_PARSE_COMMON_DIR, SYMBOLIC_REF_HEAD_IN_A_COPY, SYMBOLIC_REF_IN_A_COPY, UPDATE_REF_DETACHED_HEAD_IN_A_COPY,
    UPDATE_REFS_IN_A_COPY,
};
use crate::{Git, Request};
use saw_platform::files::presence::anything_at;

const MOST_SHALLOW_BYTES: u64 = 64 << 20;
const LARGEST_LOGS: u64 = 64 << 20;
const RAW: &[u8] = b"* -text -eol -ident -filter -working-tree-encoding\n";

/// List the repository's object folders in the copy's alternates, and copy its shallow list,
/// attributes and operation state into the copy. Gives each state file copied with its bytes.
pub(super) fn borrow_objects_and_state(git: &Git, location: &Location, bare: &Path) -> io::Result<Vec<(String, Option<Vec<u8>>)>> {
    let mut stores: Vec<PathBuf> = std::iter::once(location.objects.clone()).chain(location.alternates.iter().cloned()).collect();
    if let Some(own) = &location.folder_repository {
        let common = text_of(git, &Request::new(Some(own), REV_PARSE_COMMON_DIR.call()));
        if !common.is_empty() {
            stores.push(Path::new(&common).join("objects"));
        }
    }
    let mut named: Vec<&PathBuf> = Vec::new();
    let mut listed = Vec::new();
    for store in &stores {
        if !named.contains(&store) {
            named.push(store);
            listed.extend([store.as_os_str().as_encoded_bytes(), b"\n"].concat());
        }
    }
    fs::create_dir_all(bare.join("objects").join("info"))?;
    fs::write(bare.join("objects").join("info").join("alternates"), listed)?;
    if let Some(shallow) = regular_file(&location.common_dir.join("shallow"), MOST_SHALLOW_BYTES) {
        fs::write(bare.join("shallow"), shallow)?;
    }
    let attributes = carried_attributes(git, location);
    let info = bare.join("info");
    if !info.is_dir() {
        fs::create_dir(&info)?;
    }
    fs::write(info.join("attributes"), [attributes.as_slice(), RAW].concat())?;
    copy_state(location, bare)
}

/// Build the one attributes file equivalent to the repository's.
fn carried_attributes(git: &Git, location: &Location) -> Vec<u8> {
    let mut tracked = Vec::new();
    if let Some(own) = &location.folder_repository {
        let listing = git.run(&Request::new(Some(own), LS_FILES.call())).ok().filter(|done| done.succeeded()).map(|done| done.stdout).unwrap_or_default();
        tracked = String::from_utf8_lossy(&listing).split('\0').filter(|path| !path.is_empty()).map(String::from).collect();
    }
    let info = regular_file(&location.common_dir.join("info").join("attributes"), MOST_ATTRIBUTES_BYTES);
    carried(location.folder_repository.as_deref(), &tracked, info.as_deref())
}

/// Copy the operation state files of the command's git folder into the copy, and note its state folders.
fn copy_state(location: &Location, bare: &Path) -> io::Result<Vec<(String, Option<Vec<u8>>)>> {
    let mut state = Vec::new();
    for name in STATE_FILES.iter().chain(PSEUDO_REFS.iter()) {
        if let Some(data) = state_bytes(&location.git_dir.join(name)) {
            fs::write(bare.join(name), &data)?;
            state.push((name.to_string(), Some(data)));
        }
    }
    for name in STATE_FOLDERS {
        if anything_at(&location.git_dir.join(name)) {
            state.push((name.to_string(), None));
        }
    }
    Ok(state)
}

/// Copy every ref of the command's repository into the copy, symbolic ones as symbolic, then its
/// ref logs. Gives the refs and the symbolic refs by name.
pub(super) fn copy_refs(git: &Git, location: &Location, command: &ReplayedCommand, bare: &Path) -> Result<(BTreeMap<Vec<u8>, String>, BTreeMap<Vec<u8>, Vec<u8>>), String> {
    let listed = in_the_commands_repository(git, location, command, FOR_EACH_REF_IDS_NAMES_AND_TARGETS.call()).ok_or(REFS_NOT_COPIED)?;
    let (refs, symbolic) = refs_listed(&listed);
    if !refs.is_empty() {
        let lines: Vec<u8> = refs.iter().flat_map(|(name, id)| [b"option no-deref\ncreate ".as_slice(), name, b" ", id.as_bytes(), b"\n"].concat()).collect();
        if !succeeded(git, &fed(bare, UPDATE_REFS_IN_A_COPY.call(), lines)) {
            return Err(REFS_NOT_COPIED.into());
        }
    }
    for (name, target) in &symbolic {
        let (Ok(name), Ok(target)) = (std::str::from_utf8(name), std::str::from_utf8(target)) else { return Err(REFS_NOT_COPIED.into()) };
        succeeded(git, &Request::new(Some(bare), SYMBOLIC_REF_IN_A_COPY.with(&[name, target])));
    }
    if !copy_logs(location, bare) {
        return Err(REFS_NOT_COPIED.into());
    }
    Ok((refs, symbolic))
}

/// Copy the ref logs of the command's repository into the copy, in place of what copying its refs
/// wrote there, within their budget.
fn copy_logs(location: &Location, bare: &Path) -> bool {
    let logs = bare.join("logs");
    if logs.exists() && fs::remove_dir_all(&logs).is_err() {
        return false;
    }
    let mut sources = vec![(location.git_dir.join("logs").join("HEAD"), logs.join("HEAD"))];
    let refs_logs = location.common_dir.join("logs").join("refs");
    for found in files_below(&refs_logs) {
        let relative = found.strip_prefix(&refs_logs).map(Path::to_path_buf).unwrap_or_default();
        sources.push((found, logs.join("refs").join(relative)));
    }
    let mut budget = LARGEST_LOGS as i128;
    for (source, target) in sources {
        let Some(data) = regular_file(&source, LARGEST_STATE_FILE) else { continue };
        budget -= data.len() as i128;
        if budget < 0 {
            return false;
        }
        let written = target.parent().map_or(Ok(()), fs::create_dir_all).and_then(|_| fs::write(&target, data));
        if written.is_err() {
            return false;
        }
    }
    true
}

/// List every entry below a folder that is not a folder, leaving out links to folders and what
/// lies below them.
fn files_below(folder: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir(folder) else { return found };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_folder = fs::metadata(&path).is_ok_and(|found| found.is_dir());
        let is_link = fs::symlink_metadata(&path).is_ok_and(|found| found.file_type().is_symlink());
        match (is_folder, is_link) {
            (true, false) => found.extend(files_below(&path)),
            (true, true) => {}
            _ => found.push(path),
        }
    }
    found
}

/// Point the copy's HEAD where the command's repository points it.
pub(super) fn set_head(git: &Git, bare: &Path, head: &str) -> bool {
    if let Some(target) = head.strip_prefix("ref: ") {
        return succeeded(git, &Request::new(Some(bare), SYMBOLIC_REF_HEAD_IN_A_COPY.with(&[target.trim()])));
    }
    !head.is_empty() && succeeded(git, &Request::new(Some(bare), UPDATE_REF_DETACHED_HEAD_IN_A_COPY.with(&[head])))
}
