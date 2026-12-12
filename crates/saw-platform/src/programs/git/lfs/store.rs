//! Finds where a repository keeps its Git LFS objects, and the object a pointer names there.

use std::collections::BTreeMap;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

use saw_utils::program_text::{decoded_text, stripped};
use sha2::{Digest, Sha256};

use crate::files::{Follow, open_regular};
use crate::programs::git::lfs::named_object;
use crate::programs::git::own_view::OwnView;
use crate::sandbox::paths::real_path;

const CHUNK_BYTES: usize = 1 << 20;

/// Find where a repository keeps its Git LFS objects. Takes the view of the repository or its git
/// folder. Returns the objects folder, or None when git could not say.
pub fn store_of(view: &OwnView) -> Option<PathBuf> {
    let done = view.run(&["rev-parse", "--path-format=absolute", "--git-common-dir"], &BTreeMap::new())?;
    let text = decoded_text(&done.stdout);
    let common = stripped(&text);
    (done.succeeded() && !common.is_empty()).then(|| Path::new(common).join("lfs").join("objects"))
}

/// Hash a file's bytes with sha256. Takes the open file. Returns the digest in hex, or None when it
/// could not be read.
fn sha256_hex(mut file: fs::File) -> Option<String> {
    let mut digest = Sha256::new();
    let mut chunk = vec![0u8; CHUNK_BYTES];
    loop {
        let read = match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        digest.update(&chunk[..read]);
    }
    Some(digest.finalize().iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Find the object a pointer names in a local store, checked against the pointer. Takes the objects
/// folder and the pointer bytes. Returns the object's path when it is a regular file inside the
/// store, reached through no link, whose size and sha256 match the pointer, else None.
pub fn local_object(store: &Path, data: &[u8]) -> Option<PathBuf> {
    let (oid, size) = named_object(data)?;
    let path = store.join(&oid[..2]).join(&oid[2..4]).join(&oid);
    let found = fs::symlink_metadata(&path).ok()?;
    if !found.is_file() || found.len() != size {
        return None;
    }
    if real_path(&path) != real_path(store).join(&oid[..2]).join(&oid[2..4]).join(&oid) {
        return None;
    }
    let (file, _) = open_regular(&path, Follow::NoLinks, None).ok()?;
    (sha256_hex(file)? == oid).then_some(path)
}
