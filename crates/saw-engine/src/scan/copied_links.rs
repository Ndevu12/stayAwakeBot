//! Leads the links of a copy of a repository's files where they lead in a checkout of the repository.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use saw_platform::files::{StandsIn, Way, path_of_text, put_link};
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// Write anew each of these links that leads elsewhere in the copy than in the repository, and give the target each one stored.
pub(super) fn lead_links<'n>(stands_in: &StandsIn, names: impl Iterator<Item = &'n SurrogateText>) -> io::Result<BTreeMap<PathBuf, PathBuf>> {
    let mut led = Vec::new();
    for link in names.filter_map(path_of_text) {
        let place = stands_in.copy().join(&link);
        let Ok(stored) = fs::read_link(&place) else { continue };
        let read_at = stands_in.on_disk(&place);
        if read_at != real_path(&place) || read_at.exists() != place.exists() {
            let target = if stands_in.followed(&place).1 == Way::Loops { place.clone() } else { read_at };
            led.push((link, stored, place, target));
        }
    }
    led.into_iter().map(|(link, stored, place, target)| put_link(&target, &place).map(|()| (link, stored))).collect()
}

/// Write each of these links back the way the repository stores it.
pub(super) fn restore_links(copy: &Path, stored: &BTreeMap<PathBuf, PathBuf>) -> io::Result<()> {
    stored.iter().try_for_each(|(link, target)| put_link(target, &copy.join(link)))
}
