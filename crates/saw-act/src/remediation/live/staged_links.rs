//! Finds what the staged changes open under a tool's name through links and the last commit does not, and the staged link to take out for it.

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};

use saw_git::history::links_followed::{LedTo, WayTaken};
use saw_git::working_tree::listed_entries::{Entries, blob, has_head, head_entries};
use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use crate::remediation::linked_folders::LinkedFolders;
use crate::remediation::oracle::{ContentJudge, could_not_judge};
use crate::remediation::preserve::Checkout;
use crate::remediation::stored_links::NamedWay;

/// The answer for a link that opens an infected file.
const OPENS_A_PAYLOAD: &str = "link-opens-a-payload";

/// Some links, each by its path and the target stored for it.
pub type LinksWithTargets = BTreeSet<(String, Vec<u8>)>;

/// The last commit, with what it opens under tools' names, and the judge of what a name opens.
pub struct AgainstTheLastCommit<'a> {
    checkout: Checkout<'a>,
    committed: Entries,
    opens: &'a LinkedFolders,
    judge: &'a dyn ContentJudge,
    /// Whether a stored file is infected under a name, for each id and name judged.
    judged: RefCell<HashMap<(String, SurrogateText), bool>>,
    contents: RefCell<HashMap<String, Vec<u8>>>,
}

impl<'a> AgainstTheLastCommit<'a> {
    /// Read the last commit, None when git could not answer.
    pub fn read(checkout: Checkout<'a>, opens: &'a LinkedFolders, judge: &'a dyn ContentJudge) -> Option<AgainstTheLastCommit<'a>> {
        let committed = if has_head(checkout.git, checkout.repo)? { head_entries(checkout.git, checkout.repo)? } else { Entries::new() };
        Some(AgainstTheLastCommit { checkout, committed, opens, judge, judged: RefCell::default(), contents: RefCell::default() })
    }

    /// List the ways that lead a name through a link to an infected file the last commit does not open by it.
    /// None when git could not answer or a file could not be judged.
    fn newly_infected<'w>(&self, ways: &'w [NamedWay]) -> Option<Vec<(&'w SurrogateText, &'w SurrogateText, &'w WayTaken)>> {
        let mut found = Vec::new();
        for (name, way) in ways.iter().filter(|(_, way)| !way.links.is_empty()) {
            let Ok(LedTo::File(file, id)) = &way.led_to else { continue };
            if !(self.opens.gives(file, name) && self.holds(file, id)) && self.is_infected(name, file, id)? {
                found.push((name, file, way));
            }
        }
        Some(found)
    }

    /// Find the staged link to take out for each infected file the last commit holds: the first one on the way that the commit does not hold.
    /// None when git could not answer or a file could not be judged.
    pub fn links_to_take_out(&self, ways: &[NamedWay]) -> Option<LinksWithTargets> {
        let mut found = LinksWithTargets::new();
        for (_, file, way) in self.newly_infected(ways)? {
            let is_committed = matches!(&way.led_to, Ok(LedTo::File(_, id)) if self.holds(file, id));
            if let Some((link, target)) = way.links.iter().find(|(link, target)| !self.holds(link, target)).filter(|_| is_committed) {
                found.insert((link.with_surrogates_replaced(), blob(self.checkout.git, self.checkout.repo, target)?));
            }
        }
        Some(found)
    }

    /// Say which infected files the ways still open, empty for none. None when git could not answer or a file could not be judged.
    pub fn still_opened(&self, ways: &[NamedWay]) -> Option<String> {
        let opened: BTreeSet<String> = self.newly_infected(ways)?.into_iter().map(|(name, file, _)| format!("{} (opened as {})", plain(file, 200), plain(name, 200))).collect();
        if opened.is_empty() {
            return Some(String::new());
        }
        let named: Vec<String> = opened.into_iter().collect();
        Some(format!("your staged changes open an infected file, take it out before you commit: {}", named.join(", ")))
    }

    fn holds(&self, path: &SurrogateText, id: &str) -> bool {
        self.committed.get(path).is_some_and(|held| held.iter().any(|(_, stored)| stored == id))
    }

    fn is_infected(&self, name: &SurrogateText, file: &SurrogateText, id: &str) -> Option<bool> {
        let judged = (id.to_string(), name.clone());
        if let Some(known) = self.judged.borrow().get(&judged) {
            return Some(*known);
        }
        let mut contents = self.contents.borrow_mut();
        if !contents.contains_key(id) {
            contents.insert(id.to_string(), blob(self.checkout.git, self.checkout.repo, id)?);
        }
        let said = self.judge.confirms_behind_a_link(&contents[id], &name.with_surrogates_replaced(), file).filter(|said| !said.is_empty());
        if could_not_judge(said.as_deref()) {
            return None;
        }
        self.judged.borrow_mut().insert(judged, said.is_some());
        Some(said.is_some())
    }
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
