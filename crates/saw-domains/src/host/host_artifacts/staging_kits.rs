//! Finds a known worm's staging kit in each global module folder, in what saw harden could not
//! finish removing from it, and in what it moved aside.

use std::io;
use std::path::{Path, PathBuf};

use saw_platform::files::{Follow, identity};

use super::findings::staging_kit_finding;
use super::locations::global_folders;
use super::{ArtifactJudges, HostFacts};
use crate::host::models::HygieneIssue;

const STILL_HERE: &str = "It is still on this host, and that worm ran on this host at some point.";

/// Find the staging kit findings: one for a kit in place, one for a kit saw harden could not finish
/// removing and one for a kit it moved aside. Takes the host's facts and the kit reader. Returns
/// them, and the folders that could not be read.
pub fn staging_kit_findings(host: &HostFacts, judges: &dyn ArtifactJudges) -> (Vec<HygieneIssue>, Vec<PathBuf>) {
    let (mut in_place, mut left, mut aside, mut unread) = (false, false, false, Vec::new());
    for location in global_folders(host) {
        let looked = (|| -> io::Result<()> {
            in_place |= judges.holds_a_kit(&location)?;
            left |= !kits_beside(judges, &location, |at| judges.being_removed(at))?.is_empty();
            aside |= !kits_beside(judges, &location, |at| judges.held_aside(at))?.is_empty();
            Ok(())
        })();
        if looked.is_err() {
            unread.push(location);
        }
    }
    let mut found = Vec::new();
    if in_place {
        found.push(staging_kit_finding("A known worm's staging kit is on this host", "That worm ran on this host at some point."));
    }
    if left {
        found.push(staging_kit_finding("A known worm's staging kit is on this host", &format!("saw harden could not finish removing it. {STILL_HERE}")));
    }
    if aside {
        found.push(staging_kit_finding("A known worm's staging kit is held aside on this host", &format!("saw harden moved it aside. {STILL_HERE}")));
    }
    (found, unread)
}

/// List the entries beside a location that hold a staging kit. Takes the kit reader, the location
/// and the lister of what is beside it. Returns them, or why they could not be read.
fn kits_beside(
    judges: &dyn ArtifactJudges,
    location: &Path,
    entries_beside: impl Fn(&Path) -> io::Result<Vec<PathBuf>>,
) -> io::Result<Vec<PathBuf>> {
    let beside = match entries_beside(location) {
        Ok(beside) => beside,
        Err(error) => {
            return match identity(location, Follow::NoLinks) {
                Err(missing) if missing.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
                _ => Err(error),
            };
        }
    };
    let mut holding = Vec::new();
    for entry in beside {
        if judges.holds_a_kit(&entry)? {
            holding.push(entry);
        }
    }
    Ok(holding)
}
