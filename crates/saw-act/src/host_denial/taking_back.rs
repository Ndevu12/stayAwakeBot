//! Taking back only a denial `saw harden` placed, then putting back what it moved aside.

use std::fs;
use std::io;
use std::path::Path;

use saw_model::host_denials::{DenialOutcome, DenialState, PutBack};
use saw_platform::files::trusted_ancestor;
use saw_platform::host_denial::{Holder, empty_folder};
use saw_platform::sandbox::paths::real_path;
use saw_platform::sandbox::write::owner_of;

use super::DenialActs;
use super::sealing::unknown;
use crate::hold_aside;

/// What lies on the way to a location.
enum OnTheWay {
    NotThere,
    Unreadable,
    LeadsElsewhere,
    Clear,
}

/// Take back the denial at a location, then put back what saw moved aside to place it while the
/// location is free and it is not a known kit, which stays aside.
pub fn remove_one(acts: &DenialActs, path: &Path) -> DenialOutcome {
    let outcome = acts.remove_denial(path);
    if !matches!(outcome.state, DenialState::Removed | DenialState::NothingToRemove) {
        return outcome;
    }
    let stays_aside = |held: &Path| acts.stays_aside(held);
    match hold_aside::put_back(path, &stays_aside, &acts.hold_record) {
        PutBack::NothingHeld => outcome,
        back => DenialOutcome { put_back: Some(back), ..outcome },
    }
}

/// Judge every folder on the way to a location without following links.
fn on_the_way_to(path: &Path) -> OnTheWay {
    let above: Vec<&Path> = path.ancestors().skip(1).filter(|folder| !folder.as_os_str().is_empty()).collect();
    for folder in above.into_iter().rev() {
        let found = match fs::symlink_metadata(folder) {
            Ok(found) => found,
            Err(error) if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => return OnTheWay::NotThere,
            Err(_) => return OnTheWay::Unreadable,
        };
        if !found.file_type().is_symlink() && !found.is_dir() {
            return OnTheWay::NotThere;
        }
        if !trusted_ancestor(folder) {
            return OnTheWay::LeadsElsewhere;
        }
    }
    OnTheWay::Clear
}

impl DenialActs<'_> {
    /// Tell whether something saw moved aside must stay aside: a known kit, or a link to one.
    fn stays_aside(&self, held: &Path) -> io::Result<bool> {
        let is_link = fs::symlink_metadata(held).is_ok_and(|found| found.file_type().is_symlink());
        let folder = if is_link { real_path(held) } else { held.to_path_buf() };
        self.kits.holds_a_kit(&folder).map_err(io::Error::other)
    }

    /// Say that a location could not be read: one an administrator can take back, or one this run,
    /// already the administrator, could not.
    fn unreadable(&self, path: &Path) -> DenialOutcome {
        if self.privileged() { unknown(path, "could not be read") } else { DenialOutcome::new(path, DenialState::NeedsRoot, "could not be read") }
    }

    /// Take back a denial this tool placed, recognised by its shape, and read the removal back.
    fn remove_denial(&self, path: &Path) -> DenialOutcome {
        match on_the_way_to(path) {
            OnTheWay::NotThere => return DenialOutcome::new(path, DenialState::NothingToRemove, "not on this machine"),
            OnTheWay::Unreadable => return self.unreadable(path),
            OnTheWay::LeadsElsewhere => {
                return DenialOutcome::new(path, DenialState::NotWhereItWasNamed, "a link on the way to it points somewhere else, so it was left as it is");
            }
            OnTheWay::Clear => {}
        }
        let found = match fs::symlink_metadata(path) {
            Ok(found) => found,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return DenialOutcome::new(path, DenialState::NothingToRemove, "nothing of saw's here"),
            Err(_) => return self.unreadable(path),
        };
        match self.holder(path) {
            None if self.immutable(path) => {
                return DenialOutcome::new(
                    path,
                    DenialState::LockedOverContent,
                    "it is locked and holds files saw did not put there, so it was left locked. Run `saw audit` before anything else",
                );
            }
            None if found.file_type().is_symlink() || !found.is_dir() || !empty_folder(path) => {
                return DenialOutcome::new(path, DenialState::Occupied, "something saw did not put there is here");
            }
            None => return DenialOutcome::new(path, DenialState::NothingToRemove, "nothing of saw's here"),
            Some(Holder::Other) => return DenialOutcome::new(path, DenialState::HeldByAnotherAccount, "another account placed this one, so it was left as it is"),
            Some(Holder::Root) if !self.privileged() => {
                return DenialOutcome::new(path, DenialState::NeedsRoot, "an administrator placed this one. Run `sudo saw harden --take-back` to take it back");
            }
            Some(_) => {}
        }
        if !self.clear_immutable(path) {
            return unknown(path, "the lock could not be taken off");
        }
        if !empty_folder(path) {
            return DenialOutcome::new(
                path,
                DenialState::LeftOpenOverContent,
                "files arrived while it was unlocked, so it was left unlocked for you to read them. Run `saw audit`",
            );
        }
        if fs::remove_dir(path).is_err() {
            if self.sealed_over_nothing(path) {
                return unknown(path, "could not be removed");
            }
            if empty_folder(path) {
                return unknown(path, "could not be removed, and the lock could not be put back");
            }
            return self.hand_back(path, owner_of(path).ok(), None);
        }
        if path.exists() {
            return unknown(path, "could not be verified");
        }
        DenialOutcome::new(path, DenialState::Removed, "taken back")
    }
}
