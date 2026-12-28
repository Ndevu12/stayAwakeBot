//! Names the links a path leads through, and where it ends.

use std::path::{Path, PathBuf};

use super::stands_in::walk_down;

/// The most links followed for one path.
pub(super) const MOST_LINKS: usize = 64;

/// The way an absolute path leads: each link followed, once, and the place it ends at.
pub struct WayFollowed {
    pub links: Vec<PathBuf>,
    pub end: PathBuf,
}

/// Name each link followed on the way where an absolute path leads, each once, from what gives the target of a link.
pub fn links_on_the_way(path: &Path, target_of: &dyn Fn(&Path) -> Option<PathBuf>) -> Vec<PathBuf> {
    way_to(path, target_of).map(|way| way.links).unwrap_or_default()
}

/// Follow an absolute path from what gives the target of a link, none for a relative one.
pub fn way_to(path: &Path, target_of: &dyn Fn(&Path) -> Option<PathBuf>) -> Option<WayFollowed> {
    let (mut left, mut met, mut followed) = (Vec::new(), Vec::new(), 0);
    let mut at = walk_down(path, &mut left)?;
    while let Some(part) = left.pop() {
        if part == ".." {
            at.pop();
            continue;
        }
        at.push(part);
        let Some(target) = target_of(&at).filter(|_| followed < MOST_LINKS) else { continue };
        followed += 1;
        if !met.contains(&at) {
            met.push(at.clone());
        }
        at.pop();
        at = walk_down(&target, &mut left).unwrap_or(at);
    }
    Some(WayFollowed { links: met, end: at })
}
