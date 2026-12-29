//! The names links give the files of each commit, read where a commit gives a name another file than the one before it.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::listing::{FILE_MODE, LINK_MODE, Listed, diff_entries, introduced_by, whole_tree};
use super::whole_history::visit_changes;
use super::{CommitWithParents, Introduced, Role};
use crate::history::GitRepo;
use crate::history::folders::{folded, may_be_spelled_otherwise, place_below};
use crate::history::links_followed::{LedTo, LinkTexts};
use crate::own_view::OwnView;
use crate::{Git, Pass};

/// The folders tools read files from by name, in any letter case.
#[derive(Clone, Copy)]
pub struct ToolFolders {
    /// Tells whether a tool reads a folder of this name.
    pub is_one: fn(&str) -> bool,
    /// Tells whether a tool reads a file of this name, given second, in a folder of the first.
    pub reads: fn(&str, &str) -> bool,
    /// Tells whether a tool reads a file of this name in every folder.
    pub reads_anywhere: fn(&str) -> bool,
}

/// How many names of commits are followed at once.
const FOLLOWED_AT_ONCE: usize = 20_000;

/// What links give some commits: each file under a name of its own, and the links on the way whose text the repository does not hold.
#[derive(Default)]
pub(super) struct ThroughLinks {
    pub listed: Vec<Listed>,
    pub not_held: BTreeSet<SurrogateText>,
}

impl ThroughLinks {
    /// Give the files, None with a link the repository does not hold.
    pub(super) fn whole(self) -> Option<Vec<Listed>> {
        self.not_held.is_empty().then_some(self.listed)
    }
}

/// A name in one commit: the commit by its place in the listing, and the name.
type NameAt = (usize, SurrogateText);

/// List each name a link gives another file in a commit than in its first parent, each one added there, given what the commits change.
/// None when git could not answer.
pub(super) fn through_links<'l>(view: &OwnView, commits: &[CommitWithParents], changes: impl Iterator<Item = &'l Listed> + Clone, tools: ToolFolders) -> Option<ThroughLinks> {
    let links = Links::of(view, commits, changes.clone(), tools)?;
    if links.paths.is_empty() {
        return Some(ThroughLinks::default());
    }
    let mut touched: HashMap<&str, Vec<&Listed>> = HashMap::new();
    for change in changes {
        touched.entry(change.commit.as_str()).or_default().push(change);
    }
    let mut names: Vec<NameAt> = Vec::new();
    for (at, (commit, _)) in commits.iter().enumerate() {
        let changed = touched.get(commit.as_str()).map(Vec::as_slice).unwrap_or_default();
        names.extend(links.given_anew(changed).into_iter().map(|link| (at, links.paths[link].clone())));
    }
    let objects = GitRepo::new(view.repo, view.git, view.pass);
    let mut found = ThroughLinks::default();
    for names in names.chunks(FOLLOWED_AT_ONCE) {
        let mut listed: HashSet<(String, SurrogateText, String)> = HashSet::new();
        for given in objects.with_and_without_missing_folders(|objects| files_given(objects, commits, names, tools))? {
            found.listed.extend(given.listed.into_iter().filter(|file| listed.insert((file.commit.clone(), file.path.clone(), file.oid.clone()))));
            found.not_held.extend(given.not_held);
        }
    }
    Some(found)
}

/// List each name a link gives another file in a commit of the whole history, on every ref, stash entry and checkout, than in its first
/// parent. None when git could not answer.
pub fn names_through_links(git: &Git, pass: Option<&Pass>, repo: &Path, tools: ToolFolders) -> Option<Vec<Introduced>> {
    let view = OwnView::new(git, pass, repo);
    let mut named = Vec::new();
    visit_changes(&view, &mut |commits, changes| {
        named.extend(through_links(&view, commits, changes.iter(), tools)?.whole()?);
        Some(())
    })?;
    let version = |entry: Listed| Introduced { path: entry.path, oid: entry.oid, link: false, commit: entry.commit, role: Role::History, executable: false };
    Some(named.into_iter().map(version).collect())
}

/// Tell whether a tool reads a file at this path.
fn is_read_as_a_file(path: &SurrogateText, tools: ToolFolders) -> bool {
    let name = last_name(path);
    (tools.reads_anywhere)(&name) || (tools.reads)(path.with_surrogates_replaced().rsplit('/').nth(1).unwrap_or_default(), &name)
}

/// List the files some names of commits lead to and do not lead to in the first parent, and those a tool reads in the folders they lead to.
fn files_given(objects: &GitRepo<'_>, commits: &[CommitWithParents], names: &[NameAt], tools: ToolFolders) -> Option<ThroughLinks> {
    let mut found = ThroughLinks::default();
    let led_to = objects.led_to_where_held(&names.iter().map(|(at, name)| (commits[*at].0.clone(), name.clone())).collect::<Vec<_>>())?;
    let (mut files, mut folders): (Vec<(NameAt, String)>, Vec<(&NameAt, SurrogateText, Option<String>)>) = (Vec::new(), Vec::new());
    for (name, led_to) in names.iter().zip(led_to) {
        let is_a_tool_folder = (tools.is_one)(&last_name(&name.1));
        match led_to {
            Err(link) => _ = found.not_held.insert(link),
            Ok(LedTo::File(place, oid)) => {
                if is_a_tool_folder && objects.joins_spellings() {
                    folders.push((name, place, None));
                }
                files.push((name.clone(), oid));
            }
            Ok(LedTo::Folder(place, oid)) if is_a_tool_folder => folders.push((name, place, Some(oid))),
            Ok(_) => {}
        }
    }
    let spellings = every_spelling(objects, commits, &folders)?;
    let held = objects.folder_entries(&spellings.iter().flatten().cloned().collect())?;
    let mut read_there: BTreeSet<NameAt> = BTreeSet::new();
    for (((at, folder), _, _), ids) in folders.iter().zip(&spellings) {
        let tool_folder = last_name(folder);
        let read = ids.iter().flat_map(|id| &held[id]).filter(|(name, _)| (tools.reads)(&tool_folder, &name.with_surrogates_replaced()));
        read_there.extend(read.map(|(name, _)| (*at, place_below(folder, name))));
    }
    let led_to = objects.led_to_where_held(&read_there.iter().map(|(at, name)| (commits[*at].0.clone(), name.clone())).collect::<Vec<_>>())?;
    for (name, led_to) in read_there.into_iter().zip(led_to) {
        match led_to {
            Err(link) => _ = found.not_held.insert(link),
            Ok(led_to) => files.extend(led_to.file().map(|oid| (name, oid.clone()))),
        }
    }
    let with_a_parent: Vec<(String, SurrogateText)> = files.iter().filter_map(|((at, name), _)| Some((commits[*at].1.first()?.clone(), name.clone()))).collect();
    let mut before = objects.led_to_where_held(&with_a_parent)?.into_iter();
    for ((at, path), oid) in files {
        let (commit, parents) = &commits[at];
        let is_given_before = !parents.is_empty() && before.next()?.is_ok_and(|before| before.file() == Some(&oid));
        if !is_given_before {
            found.listed.push(Listed { commit: commit.clone(), mode: FILE_MODE.to_vec(), oid, status: b'A', path });
        }
    }
    Some(found)
}

/// Give, for each place some names lead to, the id of the folder there and, where the view shows the spellings of a folder as one
/// folder, the ids of every folder its commit holds at that place in any letter case. None when git could not answer.
fn every_spelling(objects: &GitRepo<'_>, commits: &[CommitWithParents], folders: &[(&NameAt, SurrogateText, Option<String>)]) -> Option<Vec<BTreeSet<String>>> {
    if folders.is_empty() || !objects.joins_spellings() {
        return Some(folders.iter().map(|(_, _, own)| own.iter().cloned().collect()).collect());
    }
    let spelled_otherwise = |place: &SurrogateText| encoded(place).is_some_and(|place| may_be_spelled_otherwise(&place));
    let asked: Vec<(String, SurrogateText)> =
        folders.iter().filter(|(_, place, _)| spelled_otherwise(place)).map(|((at, _), place, _)| (commits[*at].0.clone(), place.clone())).collect();
    let mut found = objects.folders_in_any_case_at(&asked)?.into_iter();
    let spellings = |(_, place, own): &(&NameAt, SurrogateText, Option<String>)| {
        let others = if spelled_otherwise(place) { found.next()? } else { Vec::new() };
        Some(others.into_iter().map(|(_, id)| id).chain(own.iter().cloned()).collect())
    };
    folders.iter().map(spellings).collect()
}

/// Every link some commits hold, each by its place in `paths`, found by the names it leads through.
struct Links {
    paths: Vec<SurrogateText>,
    by_path: HashMap<SurrogateText, usize>,
    /// The links by the last name of a path they lead to.
    by_last_name: HashMap<String, Vec<usize>>,
    /// The links by every name of a path they lead to, where another link can lie.
    by_any_name: HashMap<String, Vec<usize>>,
    /// The links that lead into a folder and out of it again, and those a tool reads a file through over a link the repository does not hold.
    given_by_any_change: Vec<usize>,
    /// The other links a tool reads a folder through over a link the repository does not hold.
    given_by_any_link: Vec<usize>,
    /// The links a tool reads a folder through, with the folder's name.
    tool_folders: Vec<(usize, String)>,
    tools: ToolFolders,
}

impl Links {
    /// Find the links the commits hold: those before the first of them, and those they add.
    fn of<'l>(view: &OwnView, commits: &[CommitWithParents], changes: impl Iterator<Item = &'l Listed>, tools: ToolFolders) -> Option<Links> {
        let is_link = |entry: &&Listed| entry.mode == LINK_MODE;
        let mut versions: BTreeMap<SurrogateText, BTreeSet<String>> = BTreeMap::new();
        let mut add = |link: &Listed| _ = versions.entry(link.path.clone()).or_default().insert(link.oid.clone());
        changes.filter(is_link).for_each(&mut add);
        let own: HashSet<&String> = commits.iter().map(|(commit, _)| commit).collect();
        let mut met = HashSet::new();
        let before: Vec<&String> = commits.iter().filter_map(|(_, parents)| parents.first()).filter(|parent| !own.contains(parent) && met.insert(*parent)).collect();
        if let Some(first) = before.first() {
            whole_tree(view, first, Some(LINK_MODE))?.iter().for_each(&mut add);
            let each_against_the_one_before: Vec<CommitWithParents> = before.windows(2).map(|pair| (pair[1].clone(), vec![pair[0].clone()])).collect();
            diff_entries(&introduced_by(view, &each_against_the_one_before)?).iter().filter(is_link).for_each(&mut add);
        }
        let ids: BTreeSet<String> = versions.values().flatten().cloned().collect();
        let texts = GitRepo::new(view.repo, view.git, view.pass).link_texts(ids.into_iter().collect())?;
        Some(Links::leading(versions, &texts, tools))
    }

    fn leading(versions: BTreeMap<SurrogateText, BTreeSet<String>>, texts: &LinkTexts, tools: ToolFolders) -> Links {
        let mut links = Links { paths: Vec::new(), by_path: HashMap::new(), by_last_name: HashMap::new(), by_any_name: HashMap::new(), given_by_any_change: Vec::new(), given_by_any_link: Vec::new(), tool_folders: Vec::new(), tools };
        let mut led_over_one_not_held: BTreeSet<usize> = BTreeSet::new();
        for (path, ids) in versions {
            let link = links.paths.len();
            let name = last_name(&path);
            let targets: Vec<Vec<String>> = ids.iter().filter_map(|id| texts.get(id)?.as_deref()).map(names_in).collect();
            if targets.iter().any(|names| leaves_a_folder(names)) {
                links.given_by_any_change.push(link);
            }
            if ids.iter().any(|id| !texts.contains_key(id)) {
                led_over_one_not_held.insert(link);
            }
            for names in &targets {
                let is_up = |name: &&String| name.as_str() == "..";
                links.by_any_name.extend_with(names.iter().filter(|name| !is_up(name)), link);
                links.by_last_name.extend_with(names.last().filter(|name| !is_up(name)), link);
            }
            if (tools.is_one)(&name) {
                links.tool_folders.push((link, name));
            }
            links.by_path.insert(path.clone(), link);
            links.paths.push(path);
        }
        links.add_those_leading_there(&mut led_over_one_not_held);
        let names: BTreeSet<String> = led_over_one_not_held.iter().map(|link| last_name(&links.paths[*link])).collect();
        for link in led_over_one_not_held {
            let name = last_name(&links.paths[link]);
            if is_read_as_a_file(&links.paths[link], tools) || (tools.is_one)(&name) && names.iter().any(|file| (tools.reads)(&name, file)) {
                links.given_by_any_change.push(link);
            } else if (tools.is_one)(&name) {
                links.given_by_any_link.push(link);
            }
        }
        links
    }

    /// Name the links that can give another file after some changes, each once.
    fn given_anew(&self, changes: &[&Listed]) -> BTreeSet<usize> {
        let mut given: BTreeSet<usize> = if changes.is_empty() { BTreeSet::new() } else { self.given_by_any_change.iter().copied().collect() };
        if changes.iter().any(|change| change.mode == LINK_MODE) {
            given.extend(&self.given_by_any_link);
        }
        for change in changes {
            given.extend(self.by_path.get(&change.path));
            self.led_to_by_name(&last_name(&change.path), &mut given);
        }
        self.add_those_leading_there(&mut given);
        given
    }

    /// Add to some links each link that can lead over one of them.
    fn add_those_leading_there(&self, given: &mut BTreeSet<usize>) {
        let mut next: Vec<usize> = given.iter().copied().collect();
        while let Some(link) = next.pop() {
            let name = last_name(&self.paths[link]);
            let mut after = BTreeSet::new();
            self.led_to_by_name(&name, &mut after);
            after.extend(self.by_any_name.get(&folded(&SurrogateText::from(name.as_str()))).into_iter().flatten());
            next.extend(after.into_iter().filter(|link| given.insert(*link)));
        }
    }

    /// Add the links that lead to a file of this name, or to a folder where a tool reads one of this name.
    fn led_to_by_name(&self, name: &str, found: &mut BTreeSet<usize>) {
        found.extend(self.by_last_name.get(&folded(&SurrogateText::from(name))).into_iter().flatten());
        found.extend(self.tool_folders.iter().filter(|(_, folder)| (self.tools.reads)(folder, name)).map(|(link, _)| *link));
    }
}

/// Adds one link under several names.
trait ExtendWith {
    fn extend_with<'n>(&mut self, names: impl IntoIterator<Item = &'n String>, link: usize);
}

impl ExtendWith for HashMap<String, Vec<usize>> {
    fn extend_with<'n>(&mut self, names: impl IntoIterator<Item = &'n String>, link: usize) {
        for name in names {
            self.entry(name.clone()).or_default().push(link);
        }
    }
}

/// Split the path a link leads to into its names, in the one letter case names are compared in.
fn names_in(target: &[u8]) -> Vec<String> {
    target.split(|byte| *byte == b'/').filter(|name| !matches!(*name, b"" | b".")).map(|name| folded(&decoded(name))).collect()
}

/// Tell whether a path leads into a folder and out of it again.
fn leaves_a_folder(names: &[String]) -> bool {
    names.windows(2).any(|pair| pair[0] != ".." && pair[1] == "..")
}

fn last_name(path: &SurrogateText) -> String {
    path.view().after_last('/').to_text().with_surrogates_replaced()
}
