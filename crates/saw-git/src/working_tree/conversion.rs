//! Compares a file with the blob its index records the way git converts it at that path, in a
//! repository saw makes over the working tree's attributes, with the operator's line-ending settings.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::calls::{
    CHECK_ATTR_CONVERSION, CHECK_ATTR_CONVERSION_IN_A_COPY, CONFIG_ATTRIBUTES_FILE, CONFIG_AUTOCRLF, CONFIG_CHECK_ROUND_TRIP_ENCODING, CONFIG_EOL, CONFIG_SAFECRLF,
    HASH_OBJECT_CONVERTED_IN_A_COPY, INIT_BARE,
};
use crate::history::GitRepo;
use crate::history::borrowed::{carried_attributes, layout};
use crate::repository_queries::RepositoryQueries;
use crate::saw_settings::SawSettings;
use crate::working_tree::listings::native_path;
use crate::working_tree::operator_files::{global_settings, home_expanded};
use crate::{Call, Git, Request};

const SYMLINK: &[u8] = b"120000";
const EXECUTABLE: &[u8] = b"100755";
pub(crate) const NO_FILTER: &[u8] = b"* -filter\n";
const UNSPECIFIED: &[u8] = b"unspecified";
const UNSET: &[u8] = b"unset";

/// Each path's conversion attributes, by attribute.
type Attributes = BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, Vec<u8>>>;

/// Read the settings that carry the end-of-line configuration and attributes file git uses for a
/// repository: the repository's own value, else the operator's global one.
pub(crate) fn conversion_settings(git: &Git, repo: &Path) -> SawSettings {
    let operator = global_settings(git, repo);
    let keys: [(Call, &str); 5] = [
        (CONFIG_AUTOCRLF.call(), "core.autocrlf"), (CONFIG_EOL.call(), "core.eol"), (CONFIG_SAFECRLF.call(), "core.safecrlf"),
        (CONFIG_CHECK_ROUND_TRIP_ENCODING.call(), "core.checkroundtripencoding"), (CONFIG_ATTRIBUTES_FILE.call(), "core.attributesfile"),
    ];
    let mut entries = Vec::new();
    for (call, key) in keys {
        let own = git.run(&Request::new(Some(repo), call)).ok().filter(|done| done.succeeded()).map(|done| String::from_utf8_lossy(&done.stdout).trim().to_string()).unwrap_or_default();
        let value = if own.is_empty() { operator.get(key).cloned().unwrap_or_default() } else { own };
        if value.is_empty() {
            continue;
        }
        let value = if key == "core.attributesfile" { home_expanded(git, &value).map_or(value, |path| path.to_string_lossy().into_owned()) } else { value };
        entries.push((key.to_string(), value));
    }
    SawSettings::new(entries)
}

/// A bare repository saw makes over a working tree's attributes, removed when dropped.
pub(crate) struct Borrowed<'a> {
    git: &'a Git,
    pub(crate) path: PathBuf,
    attributes: Vec<u8>,
}

impl<'a> Borrowed<'a> {
    /// Make the repository at `place` over the attributes of the working tree, None when it cannot be made.
    pub(crate) fn over(git: &'a Git, worktree: &Path, place: &Path) -> Option<Borrowed<'a>> {
        let operator = GitRepo::new(worktree, git, None);
        let (objects, top, format) = layout(&operator).ok()?;
        let attributes = carried_attributes(&operator, top.as_deref(), objects.parent().unwrap_or(&objects));
        let _ = fs::remove_dir_all(place);
        git.run(&Request::new(None, INIT_BARE.with_bytes(&[format.as_bytes(), place.as_os_str().as_encoded_bytes()]))).ok().filter(|done| done.succeeded())?;
        crate::own(place);
        let borrowed = Borrowed { git, path: place.to_path_buf(), attributes };
        borrowed.attributes_then(b"").then_some(borrowed)
    }

    /// Hold the working tree's attributes followed by `extra`, and tell whether they were written.
    pub(crate) fn attributes_then(&self, extra: &[u8]) -> bool {
        let info = self.path.join("info");
        fs::create_dir_all(&info).and_then(|_| fs::write(info.join("attributes"), [self.attributes.as_slice(), extra].concat())).is_ok()
    }
}

impl Drop for Borrowed<'_> {
    fn drop(&mut self) {
        crate::disown(&self.path);
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Read the conversion attributes git applies to each path in a repository, None when git could not say.
fn attributes(git: &Git, repo: &Path, call: Call, paths: &[&Vec<u8>], settings: &SawSettings) -> Option<Attributes> {
    let mut found: Attributes = paths.iter().map(|path| ((*path).clone(), BTreeMap::new())).collect();
    if paths.is_empty() {
        return Some(found);
    }
    let mut request = Request::new(Some(repo), call);
    request.stdin = Some(paths.iter().flat_map(|path| path.iter().copied().chain([0])).collect());
    request.saw_settings = Some(settings);
    let listed = git.run(&request).ok().filter(|done| done.succeeded())?.stdout;
    let fields: Vec<&[u8]> = listed.split(|byte| *byte == 0).collect();
    for triple in fields.chunks_exact(3) {
        found.entry(triple[0].to_vec()).or_default().insert(triple[1].to_vec(), triple[2].to_vec());
    }
    Some(found)
}

/// Tell whether the borrowed repository converts the paths the way the working tree does, with none
/// passing through a filter. No when git could not say.
pub(crate) fn converted_as_in(git: &Git, worktree: &Path, borrowed: &Borrowed<'_>, paths: &[&Vec<u8>], settings: &SawSettings) -> bool {
    let (Some(theirs), Some(ours)) = (attributes(git, worktree, CHECK_ATTR_CONVERSION.call(), paths, settings), attributes(git, &borrowed.path, CHECK_ATTR_CONVERSION_IN_A_COPY.call(), paths, settings)) else {
        return false;
    };
    let none = BTreeMap::new();
    paths.iter().all(|path| {
        let attrs = theirs.get(*path).unwrap_or(&none);
        let filter = attrs.get(b"filter".as_slice()).map_or(UNSPECIFIED, Vec::as_slice);
        (filter == UNSPECIFIED || filter == UNSET) && Some(attrs) == ours.get(*path).or(Some(&none))
    })
}

/// Tell whether the file at a path holds what the index records, its bytes converted by git's
/// built-in rules for that path in the borrowed repository. No when unsure.
pub(crate) fn content_matches(borrowed: &Borrowed<'_>, worktree: &Path, entry: (&[u8], &[u8], &[u8]), executable_bit_counts: bool, settings: &SawSettings) -> bool {
    let (path, mode, id) = entry;
    let Some(relative) = native_path(path) else { return false };
    let file = worktree.join(&relative);
    if passes_through_a_link(worktree, &relative) {
        return false;
    }
    let Ok(found) = fs::symlink_metadata(&file) else { return false };
    if mode == SYMLINK {
        let Ok(target) = fs::read_link(&file) else { return false };
        let queries = RepositoryQueries::new(borrowed.git, None, worktree);
        return found.file_type().is_symlink() && queries.blob_ids(&[target.as_os_str().as_encoded_bytes()]).is_some_and(|ids| ids.first().is_some_and(|blob| blob.as_bytes() == id));
    }
    if !found.is_file() || (executable_bit_counts && is_executable(&found) != (mode == EXECUTABLE)) {
        return false;
    }
    let Ok(data) = fs::read(&file) else { return false };
    let mut request = Request::new(Some(&borrowed.path), HASH_OBJECT_CONVERTED_IN_A_COPY.with_bytes(&[path]));
    request.stdin = Some(data);
    request.saw_settings = Some(settings);
    borrowed.git.run(&request).ok().filter(|done| done.succeeded()).is_some_and(|done| String::from_utf8_lossy(&done.stdout).trim().as_bytes() == id)
}

/// Tell whether a folder between a working tree and a path in it is a link.
pub(crate) fn passes_through_a_link(worktree: &Path, relative: &Path) -> bool {
    let mut here = worktree.to_path_buf();
    let parts: Vec<_> = relative.components().collect();
    parts.iter().take(parts.len().saturating_sub(1)).any(|part| {
        here.push(part);
        fs::symlink_metadata(&here).is_ok_and(|found| found.file_type().is_symlink())
    })
}

/// Tell whether a file's owner may run it.
#[cfg(unix)]
fn is_executable(found: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    found.permissions().mode() & 0o100 != 0
}

/// Tell whether a file's owner may run it: never where files carry no such bit.
#[cfg(not(unix))]
fn is_executable(_: &fs::Metadata) -> bool {
    false
}

