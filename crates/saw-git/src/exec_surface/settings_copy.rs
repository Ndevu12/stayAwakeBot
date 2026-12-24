//! Gives a copy of a repository's files the settings and hooks of the repository, where a checkout has them.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;

use saw_platform::files::presence::{anything_at, is_link};
use saw_platform::files::{StandsIn, put_link};

use super::layout::git_folders;
use super::places::{normalised, parent};
use crate::Git;

/// What follows the settings in the copy: git runs there as in a main working tree.
const OF_A_MAIN_WORKING_TREE: &[u8] = b"\n[core]\n\tbare = false\n\tworktree = ..\n";
const HEAD: &str = "ref: refs/heads/main\n";

/// Write the settings and hooks of a repository into a git folder of a copy of its files, none for a repository with no working tree.
/// The copy gets none of its objects or branches, and each path into the repository names the copy.
pub fn copy_settings(git: &Git, repository: &Path, stands_in: &StandsIn) -> io::Result<()> {
    if !anything_at(&repository.join(".git")) {
        return Ok(());
    }
    let (git_dir, common_dir) = git_folders(git, repository);
    let folder = stands_in.copy().join(".git");
    for part in ["objects", "refs"] {
        fs::create_dir_all(folder.join(part))?;
    }
    fs::write(folder.join("HEAD"), HEAD)?;
    copy_settings_file(&common_dir.join("config"), &folder.join("config"), stands_in)?;
    let of_the_worktree = [git_dir, common_dir.clone()].map(|folder| folder.join("config.worktree"));
    if let Some(own) = of_the_worktree.iter().find(|file| file.symlink_metadata().is_ok()) {
        copy_settings_file(own, &folder.join("config.worktree"), stands_in)?;
    }
    copy_entry(&common_dir.join("hooks"), &folder.join("hooks"), stands_in)
}

fn copy_settings_file(from: &Path, to: &Path, stands_in: &StandsIn) -> io::Result<()> {
    if is_link(from) {
        return copy_entry(from, to, stands_in);
    }
    let text = match fs::metadata(from) {
        Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
        Ok(found) if found.is_file() => fs::read(from)?,
        Ok(_) => return Err(io::Error::other("not a regular file")),
        Err(error) => return Err(error),
    };
    fs::write(to, [&naming_the_copy(&text, stands_in), OF_A_MAIN_WORKING_TREE].concat())
}

/// Write the copy's path in place of the repository's, wherever a text names the repository or what is in it.
fn naming_the_copy(text: &[u8], stands_in: &StandsIn) -> Vec<u8> {
    let [folder, copy] = [stands_in.folder(), stands_in.copy()].map(|path| path.as_os_str().as_encoded_bytes());
    let ends = |rest: &[u8]| rest.first().is_none_or(|byte| b"/\"' \t\r\n;".contains(byte));
    let mut written = Vec::with_capacity(text.len());
    let mut left = text;
    while let Some(at) = left.windows(folder.len()).position(|window| window == folder) {
        let after = &left[at + folder.len()..];
        written.extend_from_slice(&left[..at]);
        written.extend_from_slice(if ends(after) { copy } else { folder });
        left = after;
    }
    written.extend_from_slice(left);
    written
}

/// Copy a file, a link or a folder with all it holds, each link led where it leads for the repository. A device or a pipe is left out.
fn copy_entry(from: &Path, to: &Path, stands_in: &StandsIn) -> io::Result<()> {
    let kind = match fs::symlink_metadata(from) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        found => found?.file_type(),
    };
    if kind.is_symlink() {
        let target = fs::read_link(from)?;
        let as_written = parent(to).join(&target);
        let place = stands_in.place_written(&as_written);
        return put_link(if place == normalised(&as_written) { &target } else { &place }, to);
    }
    if kind.is_dir() {
        fs::create_dir_all(to)?;
        return fs::read_dir(from)?.try_for_each(|entry| entry.and_then(|entry| copy_entry(&entry.path(), &to.join(entry.file_name()), stands_in)));
    }
    if kind.is_file() { fs::copy(from, to).map(|_| ()) } else { Ok(()) }
}
