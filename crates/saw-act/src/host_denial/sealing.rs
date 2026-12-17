//! Locks an empty folder and hands back what a failed lock changed, each step read back.

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use saw_model::host_denials::{DenialOutcome, DenialState};
use saw_platform::host_denial::{Holder, clear_immutable_with, empty_folder, held_by_with, immutable_with, set_immutable_with};
use saw_platform::sandbox::write::{give_to, give_to_root, open_to_its_owner, owner_of, reachable_by};

use super::DenialActs;

pub(super) const ROOT_DETAIL: &str = "in place; only root can remove it";
pub(super) const SELF_DETAIL: &str = "in place; anything running as you can remove it — run again with sudo to make it root-owned";

/// An outcome saw could not establish, with why.
pub(super) fn unknown(path: &Path, why: &str) -> DenialOutcome {
    DenialOutcome::new(path, DenialState::Unknown, why)
}

impl DenialActs<'_> {
    /// Tell who holds the denial at a path, if any.
    pub(super) fn holder(&self, path: &Path) -> Option<Holder> {
        held_by_with(path, self.rights.environment, self.rights.run)
    }

    pub(super) fn immutable(&self, path: &Path) -> bool {
        immutable_with(path, self.rights.run)
    }

    pub(super) fn clear_immutable(&self, path: &Path) -> bool {
        clear_immutable_with(path, self.rights.run)
    }

    /// Grade a denial already at a path, raising one the operator or another account holds to root
    /// when this run is the administrator, giving none where no denial is.
    pub(super) fn graded(&self, path: &Path) -> Option<DenialOutcome> {
        Some(match self.holder(path)? {
            Holder::Root => DenialOutcome::new(path, DenialState::Enforcing, ROOT_DETAIL),
            _ if self.privileged() => self.take_ownership(path),
            Holder::Operator => DenialOutcome::new(path, DenialState::EnforcingAsYou, SELF_DETAIL),
            Holder::Other => DenialOutcome::new(
                path,
                DenialState::HeldByAnotherAccount,
                "a locked, empty directory here belongs to another account on this machine — run again with sudo to take it over",
            ),
        })
    }

    /// Raise a denial the operator holds to one root holds, locking it again only over nothing.
    fn take_ownership(&self, path: &Path) -> DenialOutcome {
        let Ok(owner_before) = owner_of(path) else { return unknown(path, "could not be raised to root") };
        if !self.clear_immutable(path) {
            return unknown(path, "could not be raised to root");
        }
        if give_to_root(path).is_err() {
            return self.lock_back_over_nothing(path, Some(owner_before), "could not be raised to root");
        }
        if !self.sealed_over_nothing(path) {
            return self.hand_back(path, Some(owner_before), None);
        }
        if self.holder(path) != Some(Holder::Root) {
            return self.lock_back_over_nothing(path, Some(owner_before), "could not be verified");
        }
        DenialOutcome::new(path, DenialState::Enforcing, ROOT_DETAIL)
    }

    fn lock_back_over_nothing(&self, path: &Path, owner: Option<u32>, failure: &str) -> DenialOutcome {
        if self.sealed_over_nothing(path) { unknown(path, failure) } else { self.hand_back(path, owner, None) }
    }

    /// Set the immutable flag, and tell whether it closed over an empty folder, read back after.
    pub(super) fn sealed_over_nothing(&self, path: &Path) -> bool {
        if !empty_folder(path) || !set_immutable_with(path, self.rights.run) {
            return false;
        }
        if empty_folder(path) {
            return true;
        }
        self.clear_immutable(path);
        false
    }

    /// Undo what this run changed at a path and report the state read back afterwards.
    pub(super) fn hand_back(&self, path: &Path, owner: Option<u32>, failure: Option<&str>) -> DenialOutcome {
        if open_to_its_owner(path).is_ok()
            && let Some(owner) = owner
        {
            let _ = give_to(path, &owner);
        }
        let (locked, empty) = (self.immutable(path), empty_folder(path));
        if let Some(failure) = failure
            && empty
        {
            return unknown(path, failure);
        }
        if locked {
            return DenialOutcome::new(path, DenialState::LockedOverContent, "something is in it and the lock could not be taken off — look at it before anything else");
        }
        let opening = "something arrived while the lock was off; the lock was NOT put back, so nothing is ";
        let rest = if owner.is_some_and(|owner| reachable_by(path, &owner)) {
            "sealed in and you can read and remove what is in it"
        } else {
            "sealed in, but the directory is not yours — read what is in it with sudo before anything else"
        };
        DenialOutcome::new(path, DenialState::LeftOpenOverContent, &format!("{opening}{rest}"))
    }

    /// Hand back as `hand_back` does, then remove the folder this run created while it is still that
    /// folder and empty, telling whether it was removed.
    pub(super) fn hand_back_what_was_made(&self, path: &Path, owner: Option<u32>, failure: &str, made: Option<&OwnedFd>) -> (DenialOutcome, bool) {
        let handed = self.hand_back(path, owner, Some(failure));
        match made {
            Some(made) if handed.state == DenialState::Unknown && self.remove_what_was_made(path, made) => {
                (unknown(path, &format!("{failure}; the folder this run created was removed")), true)
            }
            _ => (handed, false),
        }
    }

    /// Remove the folder this run created, held open by `made`, when it is that folder, unlocked and
    /// empty, telling whether it is gone.
    fn remove_what_was_made(&self, path: &Path, made: &OwnedFd) -> bool {
        let Ok(here) = fs::symlink_metadata(path) else { return false };
        let Ok(held) = made.try_clone().map(fs::File::from).and_then(|file| file.metadata()) else { return false };
        if here.file_type().is_symlink() || !here.is_dir() || (here.dev(), here.ino()) != (held.dev(), held.ino()) {
            return false;
        }
        if self.immutable(path) || !empty_folder(path) {
            return false;
        }
        fs::remove_dir(path).is_ok() && fs::symlink_metadata(path).is_err()
    }
}
