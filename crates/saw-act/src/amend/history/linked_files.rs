//! The stored files a link gives another name, told apart from the names saw judges them by.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::GitRepo;
use saw_git::history::links_followed::LedTo;
use saw_model::finding::Finding;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::Version;
use crate::remediation::oracle::{ContentJudge, could_not_judge};

const COMMITS_FOLLOWED_AT_ONCE: usize = 2_000;

/// One of the stored files a name can lead to, with its id.
pub struct StoredEnd<'a> {
    pub file: &'a SurrogateText,
    pub id: &'a str,
    pub is_the_only_one: bool,
}

/// Each stored file found by other names through links, with those names.
#[derive(Debug, Clone, Default)]
pub struct LinkedFiles {
    names: BTreeMap<SurrogateText, BTreeSet<SurrogateText>>,
}

impl LinkedFiles {
    /// Follow each name in one commit and keep the ones a link leads elsewhere, None when git could not answer. A name that goes over
    /// a folder the commit does not hold leads to the files `evidence` puts first, given each with the name.
    pub fn followed_in<E: Ord>(objects: &GitRepo<'_>, commit: &str, names: BTreeSet<SurrogateText>, evidence: impl Fn(&SurrogateText, StoredEnd<'_>) -> Option<E>) -> Option<LinkedFiles> {
        let asked: Vec<(String, SurrogateText)> = names.into_iter().map(|name| (commit.to_string(), name)).collect();
        let mut linked = LinkedFiles::default();
        let in_each_view = objects.with_and_without_missing_folders(|objects| objects.led_to(&asked))?;
        for (at, (_, name)) in asked.iter().enumerate() {
            let ends: Vec<&LedTo> = in_each_view.iter().map(|led_to| &led_to[at]).collect();
            let is_certain = ends.iter().all(|end| *end == ends[0]);
            let files: BTreeMap<&SurrogateText, &String> = ends.into_iter().filter_map(|end| if let LedTo::File(file, id) = end { Some((file, id)) } else { None }).collect();
            if is_certain {
                files.into_keys().for_each(|file| linked.add(file, name));
                continue;
            }
            let is_the_only_one = files.len() == 1;
            let mut by_evidence: BTreeMap<E, Vec<&SurrogateText>> = BTreeMap::new();
            for (file, id) in files {
                if let Some(evidence) = evidence(name, StoredEnd { file, id, is_the_only_one }) {
                    by_evidence.entry(evidence).or_default().push(file);
                }
            }
            by_evidence.into_values().next().into_iter().flatten().for_each(|file| linked.add(file, name));
        }
        Some(linked)
    }

    /// Note that a name leads to a stored file, nothing for the file's own path.
    pub fn add(&mut self, file: &SurrogateText, name: &SurrogateText) {
        if file != name {
            self.names.entry(file.clone()).or_default().insert(name.clone());
        }
    }

    /// Add the names found in another place.
    pub fn and(mut self, others: &LinkedFiles) -> LinkedFiles {
        for (file, names) in &others.names {
            self.names.entry(file.clone()).or_default().extend(names.iter().cloned());
        }
        self
    }

    /// Give the stored file a name leads to, the name itself when no link does.
    pub fn file_behind<'n>(&'n self, name: &'n SurrogateText) -> &'n SurrogateText {
        self.files_behind(name).next().unwrap_or(name)
    }

    /// List the stored files a name led to in the commits read.
    pub fn files_behind<'n>(&'n self, name: &'n SurrogateText) -> impl Iterator<Item = &'n SurrogateText> {
        self.names.iter().filter(move |(_, names)| names.contains(name)).map(|(file, _)| file)
    }

    /// Tell whether the operator's allowlist accepts a finding under a link's name at the stored file.
    pub fn leads_to_a_kept_file(&self, finding: &Finding, judge: &dyn ContentJudge) -> bool {
        judge.is_accepted_at_its_file(finding, self.file_behind(&finding.path))
    }

    /// List the names links give a stored file.
    pub fn names_of<'n>(&'n self, file: &'n SurrogateText) -> impl Iterator<Item = &'n SurrogateText> {
        self.names.get(file).into_iter().flatten()
    }
}

/// Each version of a name, with every stored file the name leads to for it and the commits where it does.
pub type StoredFiles<'c> = BTreeMap<Version, BTreeMap<SurrogateText, BTreeSet<&'c String>>>;

/// Find the stored files some names lead to in each commit, a file at its own path too, None when git could not answer.
pub fn stored_files<'c>(objects: &GitRepo<'_>, commits: impl Iterator<Item = &'c String>, names: &BTreeSet<&SurrogateText>) -> Option<StoredFiles<'c>> {
    let mut stored = StoredFiles::new();
    let commits: Vec<&String> = if names.is_empty() { Vec::new() } else { commits.collect() };
    for some in commits.chunks(COMMITS_FOLLOWED_AT_ONCE) {
        let asked: Vec<(String, SurrogateText)> = some.iter().flat_map(|commit| names.iter().map(|name| ((*commit).clone(), (*name).clone()))).collect();
        for led_to in objects.with_and_without_missing_folders(|objects| objects.led_to(&asked))? {
            let commits_asked = some.iter().flat_map(|commit| names.iter().map(move |_| *commit));
            for (((_, name), commit), led_to) in asked.iter().zip(commits_asked).zip(led_to) {
                if let LedTo::File(file, oid) = led_to {
                    stored.entry((name.clone(), oid)).or_default().entry(file).or_default().insert(commit);
                }
            }
        }
    }
    Some(stored)
}

/// Judges a stored file by its own path and by each name a link gives it.
pub struct ByEveryName<'a> {
    pub judge: &'a dyn ContentJudge,
    pub linked: &'a LinkedFiles,
}

impl ContentJudge for ByEveryName<'_> {
    fn confirms(&self, content: &[u8], path: &str, is_symlink: bool) -> Option<String> {
        let files = self.linked.names.iter().filter(|(file, _)| file.as_replaced_str() == path && !is_symlink);
        let through_links = files.flat_map(|(file, names)| names.iter().map(move |name| self.judge.confirms_behind_a_link(content, &name.with_surrogates_replaced(), file)));
        let mut unjudged = None;
        for verdict in std::iter::once_with(|| self.judge.confirms(content, path, is_symlink)).chain(through_links) {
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
