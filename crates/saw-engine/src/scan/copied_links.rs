//! Leads the links of a copy of a repository's files where they lead in a checkout of the repository.

use std::fs;
use std::io;
use std::path::Path;

use saw_platform::files::{StandsIn, Way, path_of_text, path_text, put_link};
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::planner::LedElsewhere;

/// A place that is never there.
const NOWHERE: &str = ".git/nowhere";

/// Write anew each of these links that leads elsewhere in the copy than in the repository, and give what each one stored.
pub(super) fn lead_links<'n>(stands_in: &StandsIn, names: impl Iterator<Item = &'n SurrogateText>) -> io::Result<Vec<LedElsewhere>> {
    let mut led = Vec::new();
    for name in names {
        let Some(place) = path_of_text(name).map(|path| stands_in.copy().join(path)) else { continue };
        let Ok(stored) = fs::read_link(&place) else { continue };
        let (leads_to, way) = stands_in.followed(&place);
        let read_at = stands_in.on_disk(&place);
        if read_at != real_path(&place) {
            let target = match way {
                Way::Open => read_at,
                Way::Broken => stands_in.copy().join(NOWHERE),
                Way::Loops => place.clone(),
            };
            led.push((LedElsewhere { path: name.clone(), stored: path_text(&stored), leads_to: path_text(&leads_to) }, place, target));
        }
    }
    led.into_iter().map(|(link, place, target)| put_link(&target, &place).map(|()| link)).collect()
}

/// Write each of these links back the way the repository stores it.
pub(super) fn restore_links(copy: &Path, led: &[LedElsewhere]) -> io::Result<()> {
    led.iter().try_for_each(|link| match (path_of_text(&link.path), path_of_text(&link.stored)) {
        (Some(path), Some(stored)) => put_link(&stored, &copy.join(path)),
        _ => Err(io::Error::other("a link has no path here")),
    })
}
