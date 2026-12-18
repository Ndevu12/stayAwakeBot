//! Writes the folder's files into the copy's working tree, holding the bytes the folder holds now.

use std::fs;
use std::io;
use std::path::Path;

use super::super::listings::{IndexEntries, index_entries, index_lines, zero_id};
use super::super::locate::Location;
use super::super::{naming_the_index, output_of, succeeded};
use super::index::set_entries;
use super::{FILES_UNREAD, INDEX_UNREAD};
use crate::calls::{CHECKOUT_INDEX_ALL_IN_A_COPY, LS_FILES_ENTRIES, UPDATE_INDEX_REFRESH_IN_A_COPY};
use crate::working_tree::listings::native_path;
use crate::working_tree::uncommitted::uncommitted_paths;
use crate::{Git, Request};

const LARGEST_OVERLAY: i128 = 1 << 30;
const CONVERSION_CHECK: &str = "conversion-check";
const MOST_COPIED_FILES: u64 = 50000;
const LARGEST_COPIED_TREE: u64 = 256 << 20;
pub const NOT_COPIED: &str = "the folder's files could not be copied for the check";
pub const UNCOMMITTED_UNREAD: &str = "the folder's uncommitted work could not be read";
pub const UNCOMMITTED_TOO_LARGE: &str = "the folder's uncommitted work is too large to check";
pub const TOO_LARGE: &str = "the folder is too large to check";

/// Write the folder's files into the copy's working tree, read into the files index, with `bare`
/// the copy's git folder.
pub(super) fn reproduce_files(git: &Git, location: &Location, work: &Path, bare: &Path, files_index: &Path, entries: &IndexEntries) -> Result<(), String> {
    let top = location.work_tree.as_deref().unwrap_or(work);
    let Some(own) = &location.folder_repository else { return copy_tree(top, work) };
    let listed = if location.writable {
        Some(entries.clone())
    } else {
        output_of(git, &Request::new(Some(own), LS_FILES_ENTRIES.call())).and_then(|listed| index_entries(&listed))
    };
    let listed = listed.ok_or(INDEX_UNREAD)?;
    let staged: IndexEntries = listed.into_iter().map(|(path, found)| (path, found.into_iter().filter(|entry| entry.2 == b"0").collect())).collect();
    let feed = index_lines(&staged, staged.iter().filter(|(_, found)| !found.is_empty()).map(|(path, _)| path), &zero_id(&location.object_format));
    if !feed.is_empty() && !set_entries(git, work, files_index, feed) {
        return Err(INDEX_UNREAD.into());
    }
    let env = naming_the_index(git, files_index);
    let mut checking_out = Request::new(Some(work), CHECKOUT_INDEX_ALL_IN_A_COPY.call());
    checking_out.env = Some(&env);
    if !succeeded(git, &checking_out) {
        return Err(NOT_COPIED.into());
    }
    let changed = uncommitted_paths(git, own, &bare.join(CONVERSION_CHECK)).ok_or(UNCOMMITTED_UNREAD)?;
    overlay(top, work, &changed)?;
    let mut refreshing = Request::new(Some(work), UPDATE_INDEX_REFRESH_IN_A_COPY.call());
    refreshing.env = Some(&env);
    if !succeeded(git, &refreshing) {
        return Err(NOT_COPIED.into());
    }
    Ok(())
}

/// Copy what the folder holds now at each changed path over the copy's working tree, within the
/// budget for uncommitted work.
fn overlay(top: &Path, work: &Path, changed: &[Vec<u8>]) -> Result<(), String> {
    let mut budget = LARGEST_OVERLAY;
    for relative in changed {
        if relative.ends_with(b"/") {
            continue;
        }
        let Some(relative) = native_path(relative) else { return Err(UNCOMMITTED_UNREAD.into()) };
        let (source, target) = (top.join(&relative), work.join(&relative));
        let found = match fs::symlink_metadata(&source) {
            Ok(found) => Some(found),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return Err(UNCOMMITTED_UNREAD.into()),
        };
        let mut placed = || -> io::Result<Option<&'static str>> {
            let is_real_folder = fs::symlink_metadata(&target).is_ok_and(|held| held.is_dir());
            if fs::symlink_metadata(&target).is_ok() && !is_real_folder {
                fs::remove_file(&target)?;
            }
            let Some(found) = &found else { return Ok(None) };
            if found.file_type().is_symlink() {
                make_parent(&target)?;
                link_like(&source, &target)?;
            } else if found.is_file() {
                budget -= i128::from(found.len());
                if budget < 0 {
                    return Ok(Some(UNCOMMITTED_TOO_LARGE));
                }
                make_parent(&target)?;
                copy_with_mode(&source, &target, found)?;
            }
            Ok(None)
        };
        match placed() {
            Ok(None) => {}
            Ok(Some(refused)) => return Err(refused.into()),
            Err(_) => return Err(UNCOMMITTED_UNREAD.into()),
        }
    }
    Ok(())
}

/// Copy a working tree that is not a repository's own into the copy's, within its budgets.
fn copy_tree(top: &Path, work: &Path) -> Result<(), String> {
    if !top.exists() {
        return Ok(());
    }
    let (mut count, mut size) = (0u64, 0u64);
    copy_folder(top, top, work, &mut count, &mut size)
}

fn copy_folder(top: &Path, folder: &Path, work: &Path, count: &mut u64, size: &mut u64) -> Result<(), String> {
    let Ok(listed) = fs::read_dir(folder) else { return Ok(()) };
    let mut below = Vec::new();
    for entry in listed.flatten() {
        let source = entry.path();
        if folder == top && entry.file_name() == ".git" {
            continue;
        }
        if fs::metadata(&source).is_ok_and(|found| found.is_dir()) {
            if !fs::symlink_metadata(&source).is_ok_and(|found| found.file_type().is_symlink()) {
                below.push(source);
            }
            continue;
        }
        *count += 1;
        let relative = source.strip_prefix(top).map_err(|_| FILES_UNREAD.to_string())?;
        let mut copied = || -> io::Result<bool> {
            let found = fs::symlink_metadata(&source)?;
            *size += found.len();
            if *count > MOST_COPIED_FILES || *size > LARGEST_COPIED_TREE {
                return Ok(false);
            }
            let target = work.join(relative);
            make_parent(&target)?;
            if found.file_type().is_symlink() {
                link_like(&source, &target)?;
            } else if found.is_file() {
                copy_with_mode(&source, &target, &found)?;
            }
            Ok(true)
        };
        match copied() {
            Ok(true) => {}
            Ok(false) => return Err(TOO_LARGE.into()),
            Err(_) => return Err(FILES_UNREAD.into()),
        }
    }
    for folder_below in below {
        copy_folder(top, &folder_below, work, count, size)?;
    }
    Ok(())
}

fn make_parent(target: &Path) -> io::Result<()> {
    target.parent().map_or(Ok(()), fs::create_dir_all)
}

/// Copy a regular file's bytes and give the copy the source's permission bits.
fn copy_with_mode(source: &Path, target: &Path, found: &fs::Metadata) -> io::Result<()> {
    fs::copy(source, target)?;
    fs::set_permissions(target, found.permissions())
}

/// Make a link at the target naming what the source link names.
fn link_like(source: &Path, target: &Path) -> io::Result<()> {
    let named = fs::read_link(source)?;
    #[cfg(unix)]
    return std::os::unix::fs::symlink(named, target);
    #[cfg(windows)]
    return std::os::windows::fs::symlink_file(named, target);
}
