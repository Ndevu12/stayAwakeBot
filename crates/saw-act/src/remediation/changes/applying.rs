//! Applies planned changes in a working copy: removes a condemned file or strips a file's text,
//! each original kept first, and says why any change was skipped.

use std::fs;
use std::io;
use std::path::Path;

use saw_model::finding::Finding;
use saw_platform::files::presence::anything_at;
use saw_platform::files::{is_reached_directly, is_safe_write_target, path_text, with_every_folder_there, with_its_folder_there};
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::backup::backup;
use super::ignore_file::GitignoreMarkers;
use super::raw_bytes::StandInText;
use super::settings_repair::strip_settings_autorun;
use super::{Change, ChangeAction, ChangeError, under};
use crate::remediation::oracle::{ABSENT, CARRIES, CHANGED, REFUSED, UNREADABLE};

/// The detail of a change to a file a removed link led to.
const LED_TO: &str = "a removed link led to it";

/// What a path's content is now: one of the oracle's answers.
pub type Condemned<'a> = &'a dyn Fn(&SurrogateText) -> String;

/// Applies changes under a root, keeping originals in a rollback store when one is given.
pub struct Applying<'a> {
    pub root: &'a Path,
    pub rollback: Option<&'a Path>,
    pub gitignore_markers: &'a GitignoreMarkers,
    pub condemned: Option<Condemned<'a>>,
}

impl Applying<'_> {
    /// Apply each change whose target still needs it, telling `on_skip` the path and reason of each skipped one.
    pub fn apply(&self, changes: &[Change], on_skip: &mut dyn FnMut(&SurrogateText, &str)) -> Result<Vec<Change>, ChangeError> {
        let mut applied = Vec::new();
        for change in changes {
            let mut led_to = None;
            let skipped = match change.action {
                ChangeAction::Remove => self.remove(change, &mut led_to)?,
                ChangeAction::StripGitignore | ChangeAction::StripSettings => self.strip(change)?,
            };
            match skipped {
                Some(reason) => on_skip(&change.path, &reason),
                None => applied.push(change.clone()),
            }
            applied.extend(led_to.map(|path| Change { action: ChangeAction::Remove, path, detail: LED_TO.into() }));
        }
        Ok(applied)
    }

    /// Remove a condemned path, None when it is gone, else why it stays, noting the file a removed link led to.
    fn remove(&self, change: &Change, led_to: &mut Option<SurrogateText>) -> io::Result<Option<String>> {
        let target = under(self.root, &change.path)?;
        let relative = target.strip_prefix(self.root).unwrap_or(&target).to_path_buf();
        let verdict = self.condemned.map_or_else(|| CARRIES.to_string(), |condemned| condemned(&change.path));
        if verdict != CARRIES && verdict != CHANGED {
            return Ok(Some(verdict));
        }
        if with_its_folder_there(&target).symlink_metadata().is_err() {
            return Ok(Some(ABSENT.into()));
        }
        if !delete_stays_in(self.root, &target) {
            return Ok(Some(REFUSED.into()));
        }
        backup(self.root, &relative, self.rollback)?;
        let removed = if target.is_dir() && !target.is_symlink() {
            fs::remove_dir_all(&target)
        } else if target.is_symlink() {
            erase_through(self.root, &target, self.condemned, led_to)
        } else {
            erase(&target)
        };
        Ok(removed.err().map(|_| REFUSED.into()))
    }

    /// Strip a file's text in place, None when it changed, else why it was left.
    fn strip(&self, change: &Change) -> Result<Option<String>, ChangeError> {
        let target = under(self.root, &change.path)?;
        let relative = target.strip_prefix(self.root).unwrap_or(&target).to_path_buf();
        if !with_every_folder_there(&target).exists() {
            return Ok(Some(ABSENT.into()));
        }
        if !is_safe_write_target(&target, self.root) {
            return Ok(Some(REFUSED.into()));
        }
        let original = match fs::metadata(&target) {
            Ok(found) if link_count(&found) > 1 => return Ok(Some(REFUSED.into())),
            Ok(_) => fs::read(&target).ok().and_then(|bytes| StandInText::of_bytes(&bytes)),
            Err(_) => None,
        };
        let Some(original) = original else { return Ok(Some(UNREADABLE.into())) };
        let stripped = match change.action {
            ChangeAction::StripGitignore => self.gitignore_markers.strip(&original.text)?,
            _ => strip_settings_autorun(&original.text)?,
        };
        if stripped == original.text {
            return Ok(Some(REFUSED.into()));
        }
        backup(self.root, &relative, self.rollback)?;
        if fs::write(&target, original.bytes_of(&stripped)).is_err() {
            return Ok(Some(REFUSED.into()));
        }
        if self.condemned.is_some_and(|condemned| condemned(&change.path) == CARRIES) {
            return Ok(Some(REFUSED.into()));
        }
        Ok(None)
    }
}

#[cfg(unix)]
fn link_count(found: &fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::nlink(found)
}

#[cfg(not(unix))]
fn link_count(_found: &fs::Metadata) -> u64 {
    1
}

#[cfg(unix)]
fn let_the_owner_write(target: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(target)?.permissions().mode();
    fs::set_permissions(target, fs::Permissions::from_mode(mode | 0o200))
}

#[cfg(not(unix))]
fn let_the_owner_write(target: &Path) -> io::Result<()> {
    let mut permissions = fs::metadata(target)?.permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    fs::set_permissions(target, permissions)
}

/// Take a file off the disk, emptying it first when another name points at its bytes.
fn erase(target: &Path) -> io::Result<()> {
    if !target.is_symlink() && link_count(&fs::metadata(target)?) > 1 {
        let _ = let_the_owner_write(target);
        fs::File::create(target)?;
        if fs::metadata(target)?.len() != 0 {
            return Err(io::Error::other(format!("{} could not be emptied", target.display())));
        }
    }
    fs::remove_file(target)
}

/// Take a link off the disk, and the repository file it points at when that file carries a payload at its own path.
fn erase_through(root: &Path, link: &Path, condemned: Option<Condemned<'_>>, led_to: &mut Option<SurrogateText>) -> io::Result<()> {
    let pointed = real_path(link);
    if let Some(condemned) = condemned
        && pointed.is_file()
        && is_safe_write_target(&pointed, root)
        && let Ok(own_path) = pointed.strip_prefix(real_path(root))
        && condemned(&path_text(own_path)) == CARRIES
    {
        erase(&pointed)?;
        *led_to = Some(path_text(own_path));
    }
    fs::remove_file(link)
}

/// Tell whether deleting a target stays inside the root and is not the root itself.
fn delete_stays_in(root: &Path, target: &Path) -> bool {
    let base = real_path(root);
    if target.is_symlink() {
        return is_reached_directly(target, root);
    }
    is_safe_write_target(target, root) && real_path(target) != base
}

/// Back up and remove each path inside a tree that is still there, noting `detail` on each change.
pub fn remove_paths(root: &Path, paths: &[SurrogateText], rollback: &Path, detail: &str) -> io::Result<Vec<Change>> {
    let mut paths = paths.to_vec();
    paths.sort();
    paths.dedup();
    let mut done = Vec::new();
    for relative in paths {
        let target = under(root, &relative)?;
        if !anything_at(&target) || !delete_stays_in(root, &target) {
            continue;
        }
        backup(root, target.strip_prefix(root).unwrap_or(&target), Some(rollback))?;
        if target.is_dir() && !target.is_symlink() { fs::remove_dir_all(&target)? } else { fs::remove_file(&target)? }
        done.push(Change { action: ChangeAction::Remove, path: relative, detail: detail.into() });
    }
    Ok(done)
}

/// Back up and remove each path the findings still name after remediation.
pub fn remove_residual(root: &Path, findings: &[Finding], rollback: &Path) -> io::Result<Vec<Change>> {
    let paths: Vec<SurrogateText> = findings.iter().map(|finding| finding.path.clone()).collect();
    remove_paths(root, &paths, rollback, "residual after remediation")
}
