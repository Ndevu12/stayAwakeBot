//! Finds the staged links that open an infected file the last commit already holds, and judges each of them a payload.

use std::collections::{BTreeSet, HashMap};

use saw_git::history::links_followed::{LedTo, WayTaken};
use saw_git::working_tree::listed_entries::{blob, has_head, head_entries, index_entries};
use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::remediation::linked_folders::LinkedFolders;
use crate::remediation::oracle::{ContentJudge, could_not_judge};
use crate::remediation::preserve::Checkout;

/// The answer for such a link.
const OPENS_A_PAYLOAD: &str = "link-opens-a-payload";

/// Some links, each by its path and the target stored for it.
pub type LinksWithTargets = BTreeSet<(String, Vec<u8>)>;

/// Find each staged link on the way from a tool's name to an infected file that the last commit holds and does not open by that name.
/// None when git could not answer or such a file could not be judged.
pub fn links_to_committed_payloads(checkout: &Checkout<'_>, ways: &[(SurrogateText, WayTaken)], opened_in_the_last_commit: &LinkedFolders, judge: &dyn ContentJudge) -> Option<LinksWithTargets> {
    let mut found = LinksWithTargets::new();
    let (git, repo) = (checkout.git, checkout.repo);
    if ways.is_empty() || !has_head(git, repo)? {
        return Some(found);
    }
    let (staged, committed) = (index_entries(git, repo)?, head_entries(git, repo)?);
    let mut contents: HashMap<&String, Vec<u8>> = HashMap::new();
    for (name, way) in ways {
        let Ok(LedTo::File(file, id)) = &way.led_to else { continue };
        let is_committed = staged.get(file).is_some_and(|held| held.iter().any(|(_, staged)| staged == id)) && committed.get(file).is_some_and(|held| held.iter().any(|(_, stored)| stored == id));
        if way.links.is_empty() || !is_committed || opened_in_the_last_commit.gives(file, name) {
            continue;
        }
        if !contents.contains_key(id) {
            contents.insert(id, blob(git, repo, id)?);
        }
        let said = judge.confirms_behind_a_link(&contents[id], &name.with_surrogates_replaced(), file).filter(|said| !said.is_empty());
        if could_not_judge(said.as_deref()) {
            return None;
        }
        if said.is_none() {
            continue;
        }
        for (link, target) in way.links.iter().filter(|(link, target)| !committed.get(link).is_some_and(|held| held.iter().any(|(_, stored)| stored == target))) {
            found.insert((link.with_surrogates_replaced(), blob(git, repo, target)?));
        }
    }
    Some(found)
}

/// Judges some links payloads, and anything else like another judge.
pub struct WithLinksToPayloads<'a> {
    pub judge: &'a dyn ContentJudge,
    pub links: &'a LinksWithTargets,
}

impl ContentJudge for WithLinksToPayloads<'_> {
    fn confirms(&self, content: &[u8], path: &str, is_symlink: bool) -> Option<String> {
        if is_symlink && self.links.iter().any(|(link, target)| link == path && target == content) {
            return Some(OPENS_A_PAYLOAD.to_string());
        }
        self.judge.confirms(content, path, is_symlink)
    }

    fn confirms_behind_a_link(&self, content: &[u8], name: &str, file: &SurrogateText) -> Option<String> {
        self.judge.confirms_behind_a_link(content, name, file)
    }

    fn is_accepted_at_its_file(&self, finding: &Finding, file: &SurrogateText) -> bool {
        self.judge.is_accepted_at_its_file(finding, file)
    }
}
