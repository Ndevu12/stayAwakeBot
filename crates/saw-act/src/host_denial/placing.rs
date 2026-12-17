//! Places the denial at a location: creates and locks an empty folder, or moves what is there aside
//! first, and deletes a known worm's staging kit met there.

use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;

use saw_model::host_denials::{DenialOutcome, DenialState, HELD_ASIDE_MARK, KitRemoval, REMOVING_MARK};
use saw_platform::files::{marked_beside, trusted_ancestor};
use saw_platform::host_denial::{Holder, can_write_into, empty_folder, lock_needs_privilege};
use saw_platform::sandbox::write::{close_to_writes, give_to_root, hold_entry, owner_of};

use super::DenialActs;
use super::sealing::{ROOT_DETAIL, SELF_DETAIL, unknown};
use crate::PassStopped;
use crate::hold_aside::{self, Held};
use crate::remove_kit;

const MOVE_NEEDS_ROOT_DETAIL: &str =
    "something is where this control goes, and only an administrator can move it aside and lock the control here — run again with sudo";
const LOCK_NEEDS_ROOT_DETAIL: &str = "only an administrator can lock a folder on this system — run again with sudo; nothing was left in its place";

/// Place the denial at a location, moving aside what is there first and never removing it but a
/// known worm's staging kit, then delete every kit saw had moved aside beside it.
pub fn apply_one(acts: &DenialActs, path: &Path) -> Result<DenialOutcome, PassStopped> {
    let outcome = acts.apply(path, true)?;
    if outcome.kit == Some(KitRemoval::Left) {
        return Ok(outcome);
    }
    Ok(match acts.remove_kits_beside(path)? {
        None => outcome,
        beside => DenialOutcome { kit: beside, ..outcome },
    })
}

fn occupied(path: &Path) -> DenialOutcome {
    DenialOutcome::new(path, DenialState::Occupied, "already had something in it, so it was not changed")
}

fn is_real_folder(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|found| !found.file_type().is_symlink() && found.is_dir())
}

/// Create a location and each missing folder above it one at a time, each a trusted folder.
fn create_where_it_was_named(path: &Path) -> bool {
    let above: Vec<&Path> = path.ancestors().skip(1).filter(|folder| !folder.as_os_str().is_empty()).collect();
    for folder in above.into_iter().rev() {
        match fs::symlink_metadata(folder) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if fs::create_dir(folder).is_err() {
                    return false;
                }
            }
            Err(_) => return false,
            Ok(_) => {}
        }
        if !trusted_ancestor(folder) {
            return false;
        }
    }
    fs::create_dir(path).is_ok() && is_real_folder(path)
}

/// Tell whether the folder a denial goes in exists, a folder that cannot be read counting as there.
fn parent_is_here(path: &Path) -> bool {
    let Some(parent) = path.parent() else { return true };
    match fs::metadata(parent) {
        Ok(found) => found.is_dir(),
        Err(error) => error.kind() != io::ErrorKind::NotFound,
    }
}

/// Tell whether a location sits inside a Node installation, whose own removal a lock would break.
fn inside_a_node_installation(path: &Path) -> bool {
    path.parent().and_then(Path::parent).is_some_and(|prefix| prefix.join("bin").join("node").exists())
}

impl DenialActs<'_> {
    /// Create the denial where the location is free, or where `may_move` allows, once what is there
    /// was moved aside.
    fn apply(&self, path: &Path, may_move: bool) -> Result<DenialOutcome, PassStopped> {
        if let Some(already) = self.graded(path) {
            return Ok(already);
        }
        if !parent_is_here(path) {
            return Ok(DenialOutcome::new(path, DenialState::NotHereYet, "the directory this would go in is not on this machine, so nothing was created"));
        }
        if inside_a_node_installation(path) {
            return Ok(DenialOutcome::new(
                path,
                DenialState::InALiveInstall,
                "inside a Node installation — locking it here would stop that version being removed or upgraded, so it was left as it stood",
            ));
        }
        let found = match fs::symlink_metadata(path) {
            Ok(found) => Some(found),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return Ok(unknown(path, "could not be read")),
        };
        match found {
            Some(found) if found.file_type().is_symlink() || !found.is_dir() || !empty_folder(path) => {
                return if may_move { self.override_at(path) } else { Ok(occupied(path)) };
            }
            Some(_) => {}
            None if !create_where_it_was_named(path) => {
                if !self.privileged() && !can_write_into(path) {
                    return Ok(DenialOutcome::new(path, DenialState::NeedsRoot, "this location is not yours to write to — run again with sudo"));
                }
                return Ok(unknown(path, "could not be created"));
            }
            None => {}
        }
        let made = if found.is_none() { hold_entry(path, true).ok().map(std::os::fd::OwnedFd::from) } else { None };
        self.seal(path, made.as_ref(), may_move)
    }

    /// Make the empty folder read-only and lock it, handing back what this run changed when either
    /// fails.
    fn seal(&self, path: &Path, made: Option<&OwnedFd>, may_move: bool) -> Result<DenialOutcome, PassStopped> {
        let owner_before = owner_of(path).ok();
        if close_to_writes(path).is_err() || (self.privileged() && give_to_root(path).is_err()) {
            return Ok(self.hand_back_what_was_made(path, owner_before, "could not be written", made).0);
        }
        if !is_real_folder(path) || !empty_folder(path) {
            let handed = self.hand_back(path, owner_before, None);
            return self.override_what_arrived(path, handed, may_move);
        }
        if !self.sealed_over_nothing(path) {
            let (handed, removed) = self.hand_back_what_was_made(path, owner_before, "could not be verified", made);
            if removed && lock_needs_privilege() && !self.privileged() {
                return Ok(DenialOutcome::new(path, DenialState::NeedsRoot, LOCK_NEEDS_ROOT_DETAIL));
            }
            return self.override_what_arrived(path, handed, may_move);
        }
        Ok(match self.holder(path) {
            Some(Holder::Root) => DenialOutcome::new(path, DenialState::Enforcing, ROOT_DETAIL),
            Some(Holder::Operator) => DenialOutcome::new(path, DenialState::EnforcingAsYou, SELF_DETAIL),
            _ => self.hand_back_what_was_made(path, owner_before, "could not be verified", made).0,
        })
    }

    /// Move aside what arrived while the location was open and place the denial once more, while a
    /// move is still allowed.
    fn override_what_arrived(&self, path: &Path, handed: DenialOutcome, may_move: bool) -> Result<DenialOutcome, PassStopped> {
        if handed.state == DenialState::LeftOpenOverContent && may_move { self.override_at(path) } else { Ok(handed) }
    }

    /// Move what is at a location aside and place the denial there, deleting a known kit instead.
    fn override_at(&self, path: &Path) -> Result<DenialOutcome, PassStopped> {
        if self.is_the_kit(path)
            && let Some(removed) = self.remove_the_kit(path)?
        {
            return Ok(removed);
        }
        if lock_needs_privilege() && !self.privileged() {
            return Ok(DenialOutcome::new(path, DenialState::NeedsRoot, MOVE_NEEDS_ROOT_DETAIL));
        }
        match hold_aside::hold(path) {
            None => Ok(unknown(path, "could not be read")),
            Some(held) => self.move_and_place(path, &held),
        }
    }

    /// Move what is held aside and place the denial, putting it back when the denial fails.
    fn move_and_place(&self, path: &Path, held: &Held) -> Result<DenialOutcome, PassStopped> {
        let moved = hold_aside::move_aside(path, held, self.now, self.rights, &self.hold_record);
        if moved.mismatch {
            return Ok(unknown(path, "what was here changed while saw moved it, so it was put back and no control was placed"));
        }
        if let Some(why) = &moved.not_recorded {
            return Ok(unknown(path, why));
        }
        let Some(aside) = moved.held else {
            return Ok(if self.privileged() { occupied(path) } else { DenialOutcome::new(path, DenialState::NeedsRoot, MOVE_NEEDS_ROOT_DETAIL) });
        };
        let placed = self.apply(path, false)?;
        if matches!(placed.state, DenialState::Enforcing | DenialState::EnforcingAsYou) {
            return Ok(DenialOutcome { moved_aside: true, ..placed });
        }
        if hold_aside::put_back_this(path, &aside, &held.seen) {
            return Ok(placed);
        }
        Ok(DenialOutcome {
            moved_aside: true,
            ..unknown(path, "saw moved what was here aside, could not place the control and could not put it back, so it is still beside where it was")
        })
    }

    /// Delete the known kit at a location and place the denial there, giving none for any other folder.
    fn remove_the_kit(&self, path: &Path) -> Result<Option<DenialOutcome>, PassStopped> {
        let removal = remove_kit::remove(path, &self.capture_dir, None, self.now, self.kits, self.rights)?;
        if removal.mismatch {
            return Ok(Some(unknown(path, "what was here changed while saw removed it, so it was put back and no control was placed")));
        }
        if removal.left.is_some() {
            return Ok(Some(DenialOutcome { kit: Some(KitRemoval::Left), ..unknown(path, "a known worm's staging kit could not be fully removed") }));
        }
        if !removal.removed {
            return Ok(None);
        }
        Ok(Some(DenialOutcome { kit: Some(KitRemoval::Removed), ..self.apply(path, false)? }))
    }

    /// Delete every known kit saw had moved aside, or was removing, beside a location.
    fn remove_kits_beside(&self, path: &Path) -> Result<Option<KitRemoval>, PassStopped> {
        let (Ok(held), Ok(removing)) = (marked_beside(path, HELD_ASIDE_MARK), marked_beside(path, REMOVING_MARK)) else { return Ok(None) };
        let mut found = None;
        for entry in held.iter().chain(&removing) {
            if !self.is_the_kit(entry) {
                continue;
            }
            let removal = remove_kit::remove(entry, &self.capture_dir, Some(path), self.now, self.kits, self.rights)?;
            if removal.left.is_some() || removal.mismatch {
                found = Some(KitRemoval::Left);
            } else if removal.removed && found != Some(KitRemoval::Left) {
                found = Some(KitRemoval::Removed);
            }
        }
        Ok(found)
    }
}
