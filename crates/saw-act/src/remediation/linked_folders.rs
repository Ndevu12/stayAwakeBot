//! Tells the name a tool opens a file by, through a link to the file or its folder, from the file a repair acts on.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use saw_detect::tool_names::{is_a_tool_folder, is_read_by_a_tool};
use saw_git::Git;
use saw_git::history::reads::SYMLINK_MODE;
use saw_git::working_tree::listed_entries::{Entries, head_entries, index_entries};
use saw_model::finding::{Confidence, Finding, Remediation};
use saw_platform::files::{links_on_the_way, path_of_text, path_text};
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText, joined};
use saw_utils::safe_text::plain;

use super::changes::{ChangeAction, repair_for};
use super::oracle::{ContentJudge, could_not_judge};

/// What the mode of every regular file starts with.
const REGULAR_FILE: &str = "100";

/// The files a tool opens through links, each with the names it opens them by.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkedFolders {
    opened_as: BTreeMap<SurrogateText, BTreeSet<SurrogateText>>,
}

impl LinkedFolders {
    /// Find the linked tool folders of a checkout, and the links to files its findings name, among what its index and its current commit store.
    pub fn in_checkout(git: &Git, repo: &Path, findings: &[Finding]) -> LinkedFolders {
        let mut stored = index_entries(git, repo).unwrap_or_default();
        for (path, listed) in head_entries(git, repo).unwrap_or_default() {
            stored.entry(path).or_default().extend(listed);
        }
        LinkedFolders::among(repo, &stored, findings)
    }

    /// Find the linked tool folders, and the links to files some findings name, among stored entries whose files are below a root.
    pub fn among(root: &Path, stored: &Entries, findings: &[Finding]) -> LinkedFolders {
        let mut links_to: BTreeMap<SurrogateText, Vec<&SurrogateText>> = BTreeMap::new();
        for link in stored_with(stored, SYMLINK_MODE).filter(|link| is_name(folder_and_name(link).1, is_a_tool_folder)) {
            if let Some(folder) = behind_one_link(root, link) {
                links_to.entry(folder).or_default().push(link);
            }
        }
        let mut opened_as: BTreeMap<SurrogateText, BTreeSet<SurrogateText>> = BTreeMap::new();
        for file in stored_with(stored, REGULAR_FILE).filter(|_| !links_to.is_empty()) {
            let (folder, name) = folder_and_name(file);
            for link in links_to.get(&folder.to_text()).into_iter().flatten().filter(|link| is_opened_in(link, name)) {
                opened_as.entry(file.clone()).or_default().insert(joined([link.view(), name], "/"));
            }
        }
        LinkedFolders { opened_as }.and(&LinkedFolders::behind_file_links(root, stored, findings))
    }

    /// Add the linked folders found in another place.
    pub fn and(mut self, others: &LinkedFolders) -> LinkedFolders {
        for (file, names) in &others.opened_as {
            self.opened_as.entry(file.clone()).or_default().extend(names.iter().cloned());
        }
        self
    }

    /// Find the file below a root behind each confirmed finding whose path leads through links.
    pub fn behind_findings(root: &Path, findings: &[Finding]) -> LinkedFolders {
        let mut opened_as: BTreeMap<SurrogateText, BTreeSet<SurrogateText>> = BTreeMap::new();
        for finding in findings.iter().filter(|finding| finding.confidence == Confidence::Confirmed) {
            if let Some(file) = file_behind_links(root, &finding.path) {
                opened_as.entry(file).or_default().insert(finding.path.clone());
            }
        }
        LinkedFolders { opened_as }
    }

    /// Find the stored file behind each confirmed finding at a link to a file.
    fn behind_file_links(root: &Path, stored: &Entries, findings: &[Finding]) -> LinkedFolders {
        let is_stored = |file: &SurrogateText| stored.get(file).is_some_and(|listed| listed.iter().any(|(mode, _)| mode.starts_with(REGULAR_FILE)));
        LinkedFolders::behind_findings(root, findings).only(|file, name| is_stored(file) && behind_one_link(root, name).as_ref() == Some(file))
    }

    /// Tell whether a finding is at a link to a file the operator's allowlist accepts it at.
    pub fn leads_to_an_accepted_file(&self, finding: &Finding, judge: &dyn ContentJudge) -> bool {
        let file = self.file_behind(&finding.path);
        file != &finding.path && judge.is_accepted_at_its_file(finding, file)
    }

    /// Tell whether a link gives a file this name.
    pub fn gives(&self, file: &SurrogateText, name: &SurrogateText) -> bool {
        self.opened_as.get(file).is_some_and(|names| names.contains(name))
    }

    /// Keep the names that pass, and the files left with one.
    pub fn only(mut self, passes: impl Fn(&SurrogateText, &SurrogateText) -> bool) -> LinkedFolders {
        self.opened_as.retain(|file, names| {
            names.retain(|name| passes(file, name));
            !names.is_empty()
        });
        self
    }

    /// Keep the names that lead to no such file below a root now.
    pub fn no_longer_opened(self, root: &Path) -> LinkedFolders {
        self.only(|file, name| file_behind_links(root, name).as_ref() != Some(file))
    }

    /// Give each file with each name a link gives it.
    pub fn each(&self) -> impl Iterator<Item = (&SurrogateText, &SurrogateText)> {
        self.opened_as.iter().flat_map(|(file, names)| names.iter().map(move |name| (file, name)))
    }

    /// Give every name a link gives a file.
    pub fn names(&self) -> BTreeSet<SurrogateText> {
        self.opened_as.values().flatten().cloned().collect()
    }

    /// Give each file a link leads to.
    pub fn files(&self) -> impl Iterator<Item = &SurrogateText> {
        self.opened_as.keys()
    }

    /// Say by which names a tool opens a stored file through a link, None for a file no link leads to.
    pub fn opened_as(&self, file: &SurrogateText) -> Option<String> {
        let names: Vec<String> = self.opened_as.get(file)?.iter().map(|name| plain(name, 200)).collect();
        Some(format!("opened as {}", names.join(" and ")))
    }

    /// Give the stored file a name leads to, the name itself when it leads through no single link.
    pub fn file_behind<'n>(&'n self, name: &'n SurrogateText) -> &'n SurrogateText {
        self.opened_as.iter().find(|(_, names)| names.contains(name)).map_or(name, |(file, _)| file)
    }

    /// Put each confirmed finding at the stored file a repair acts on, one for a file found under several names, and leave one the
    /// operator's allowlist accepts at that file where it is.
    pub fn at_their_files(&self, findings: Vec<Finding>, judge: &dyn ContentJudge) -> Vec<Finding> {
        let mut placed: Vec<Finding> = Vec::with_capacity(findings.len());
        for finding in findings {
            let file = Some(self.file_behind(&finding.path)).filter(|file| finding.confidence == Confidence::Confirmed && !judge.is_accepted_at_its_file(&finding, file));
            let finding = file.and_then(|file| at_file(&finding, file)).unwrap_or(finding);
            if !self.opened_as.contains_key(&finding.path) || !placed.contains(&finding) {
                placed.push(finding);
            }
        }
        placed
    }
}

impl FromIterator<(SurrogateText, SurrogateText)> for LinkedFolders {
    /// Collect files, each beside a name a link gives it.
    fn from_iter<T: IntoIterator<Item = (SurrogateText, SurrogateText)>>(files: T) -> LinkedFolders {
        let mut opened_as: BTreeMap<SurrogateText, BTreeSet<SurrogateText>> = BTreeMap::new();
        for (file, name) in files {
            opened_as.entry(file).or_default().insert(name);
        }
        LinkedFolders { opened_as }
    }
}

/// Judges a stored file by its own path and by each name a link gives it.
pub struct ByEveryName<'a> {
    pub judge: &'a dyn ContentJudge,
    pub linked: &'a LinkedFolders,
}

impl ContentJudge for ByEveryName<'_> {
    fn confirms(&self, content: &[u8], path: &str, is_symlink: bool) -> Option<String> {
        let files = self.linked.opened_as.iter().filter(|(file, _)| file.as_replaced_str() == path && !is_symlink);
        let through_links = files.flat_map(|(file, names)| names.iter().map(move |name| self.judge.confirms_behind_a_link(content, &name.with_surrogates_replaced(), file)));
        let mut unjudged = None;
        for verdict in std::iter::once_with(|| self.judge.confirms(content, path, is_symlink)).chain(through_links) {
            let verdict = verdict.filter(|said| !said.is_empty());
            if could_not_judge(verdict.as_deref()) {
                unjudged = verdict;
            } else if verdict.is_some() {
                return verdict;
            }
        }
        unjudged
    }

    fn is_accepted_at_its_file(&self, finding: &Finding, file: &SurrogateText) -> bool {
        self.judge.is_accepted_at_its_file(finding, file)
    }
}

/// Give a finding at the file behind its name with the repair its name calls for, None when it has none.
fn at_file(finding: &Finding, file: &SurrogateText) -> Option<Finding> {
    let is_named_alike = folder_and_name(file).1.to_text() == folder_and_name(&finding.path).1.to_text();
    let remediation = match finding.remediation {
        Remediation::RemoveForeignVscode if !is_named_alike => match repair_for(finding)?.action {
            ChangeAction::Remove => Remediation::RemoveFile,
            ChangeAction::StripSettings => Remediation::StripVscodeSettings,
            _ => return None,
        },
        kept => kept,
    };
    Some(Finding { path: file.clone(), remediation, ..finding.clone() })
}

/// Give the paths stored under a mode that starts this way.
pub(super) fn stored_with<'e>(stored: &'e Entries, mode_start: &'static str) -> impl Iterator<Item = &'e SurrogateText> {
    stored.iter().filter(move |(_, listed)| listed.iter().any(|(mode, _)| mode.starts_with(mode_start))).map(|(path, _)| path)
}

/// Split a stored path into its folder, empty at the root, and its name.
pub(super) fn folder_and_name(path: &SurrogateText) -> (SurrogateStr<'_>, SurrogateStr<'_>) {
    path.view().rsplit_once('/').unwrap_or(("".into(), path.view()))
}

/// Tell whether a tool opens a file of this name in the folder a link stands for.
pub(super) fn is_opened_in(link: &SurrogateText, name: SurrogateStr<'_>) -> bool {
    is_name(folder_and_name(link).1, |folder| is_name(name, |name| is_read_by_a_tool(folder, name)))
}

/// Tell whether a name passes, also where another part of its path is not text.
pub(super) fn is_name(name: SurrogateStr<'_>, passes: impl Fn(&str) -> bool) -> bool {
    name.to_text().as_str().is_some_and(passes)
}

/// Name the file or folder below the root that a link leads to with no other link on the way.
fn behind_one_link(root: &Path, link: &SurrogateText) -> Option<SurrogateText> {
    let root = real_path(root);
    let place = root.join(path_of_text(link)?);
    let links = links_on_the_way(&place, &|at| fs::read_link(at).ok());
    (links == [place.clone()]).then(|| name_below(&root, &real_path(&place)))?
}

/// Name the file below the root that a path leads to through links, None for a path no link is on.
fn file_behind_links(root: &Path, path: &SurrogateText) -> Option<SurrogateText> {
    let root = real_path(root);
    let place = root.join(path_of_text(path)?);
    let links = links_on_the_way(&place, &|at| fs::read_link(at).ok());
    (!links.is_empty()).then(|| name_below(&root, &real_path(&place)))?
}

/// Name a place below a root the way git stores it, None for a place elsewhere.
fn name_below(root: &Path, place: &Path) -> Option<SurrogateText> {
    let name = path_text(place.strip_prefix(root).ok()?);
    Some(if cfg!(windows) { name.view().replace('\\', "/") } else { name })
}
