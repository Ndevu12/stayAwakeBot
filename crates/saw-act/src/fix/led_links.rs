//! Leads the links that leave a fix's copy where they lead with the base in the repository's main checkout, and keeps the target git stores for each.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use saw_git::Git;
use saw_git::working_tree::checkouts::{main_checkout, tracked_files};
use saw_platform::files::{StandsIn, Way, path_of_text, put_link};
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_text::SurrogateText;

/// The links of a copy written with another target than the stored one.
#[derive(Debug, Clone, Default)]
pub(super) struct LedLinks(BTreeMap<PathBuf, Targets>);

/// The target the copy holds for a link and the one git stores.
#[derive(Debug, Clone)]
struct Targets {
    held: PathBuf,
    stored: PathBuf,
}

impl LedLinks {
    /// Write anew each of these links that leaves the copy and leads, in the repository's main checkout, to what the copy holds.
    pub(super) fn lead<'n>(git: &Git, repo: &Path, copy: &Path, links: impl Iterator<Item = &'n SurrogateText>) -> io::Result<LedLinks> {
        let root = real_path(copy);
        let leaves = |link: &PathBuf| fs::read_link(copy.join(link)).is_ok() && !real_path(&copy.join(link)).starts_with(&root);
        let leaving: Vec<PathBuf> = links.filter_map(path_of_text).filter(leaves).collect();
        if leaving.is_empty() {
            return Ok(LedLinks::default());
        }
        let as_checked_out = |folder: PathBuf| Some(StandsIn::new(&folder, copy, Arc::new(tracked_files(git, &folder)?)));
        let Some(checkout) = main_checkout(git, repo).and_then(as_checked_out) else { return Ok(LedLinks::default()) };
        let led = leaving.into_iter().filter_map(|link| {
            let place = copy.join(&link);
            let held = place_in_the_copy(&checkout, &place)?;
            Some((link, Targets { held, stored: fs::read_link(&place).ok()? }))
        });
        let led = LedLinks(led.collect());
        led.0.iter().try_for_each(|(link, targets)| put_link(&targets.held, &copy.join(link)))?;
        Ok(led)
    }

    /// Give the target git stores for a link of the copy that holds this one.
    pub(super) fn stored_target(&self, link: &Path, held: PathBuf) -> PathBuf {
        self.0.get(link).filter(|targets| targets.held == held).map_or(held, |targets| targets.stored.clone())
    }
}

/// Give the place in the copy a link leads to in a checkout, None when it leads elsewhere or to nothing.
fn place_in_the_copy(checkout: &StandsIn, link: &Path) -> Option<PathBuf> {
    let leads_to = Some(checkout.on_disk(link)).filter(|_| matches!(checkout.followed(link).1, Way::Open | Way::OnceAFolderIsThere))?;
    (leads_to.starts_with(checkout.copy()) && leads_to.symlink_metadata().is_ok()).then_some(leads_to)
}
