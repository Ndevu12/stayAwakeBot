//! The files that are a payload only together, in the commits that bring them together.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_detect::matchers::FilePath;
use saw_git::history::GitRepo;
use saw_git::history::folders::{FolderAt, FolderEntries, place_below};
use saw_git::history::reads::SYMLINK_MODE;
use saw_git::pushed::{Introduced, Role};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::invocation::folder_of;

use super::LocalRun;

/// A commit with its parents and the role its versions take.
pub type CommitInRole = (String, Vec<String>, Role);

/// One version of a file: its path and id.
type Version = (SurrogateText, String);

impl LocalRun<'_> {
    /// Tell whether what a file is depends on another one, or another one on it.
    pub fn is_judged_with_another(&self, path: &SurrogateText) -> bool {
        let file = FilePath::new(path.clone());
        self.signatures.groups().iter().filter_map(|(name, _)| self.matchers.get(name)).any(|matcher| matcher.reads_beside(&file).is_some() || matcher.is_read_for(&file))
    }

    /// Pair the files judged beside one another in the folders of the named ones, in any letter case, in each commit where no parent holds
    /// the same two versions together. Gives each pair once, None when git could not answer.
    pub fn brought_together(&self, repo: &Path, named: &BTreeSet<SurrogateText>, commits: &[CommitInRole]) -> Option<Vec<[Introduced; 2]>> {
        let in_each_view = GitRepo::new(repo, self.git, None).with_and_without_missing_folders(|objects| self.brought_together_in(objects, named, commits))?;
        let mut met: BTreeSet<[Version; 2]> = BTreeSet::new();
        let versions = |pair: &[Introduced; 2]| pair.each_ref().map(|file| (file.path.clone(), file.oid.clone()));
        Some(in_each_view.into_iter().flatten().filter(|pair| met.insert(versions(pair))).collect())
    }

    /// Pair the files as `brought_together` does, asking the given objects.
    fn brought_together_in(&self, objects: &GitRepo<'_>, named: &BTreeSet<SurrogateText>, commits: &[CommitInRole]) -> Option<Vec<[Introduced; 2]>> {
        let folders: Vec<SurrogateText> = named.iter().map(|path| folder_of(path.view())).collect::<BTreeSet<_>>().into_iter().collect();
        let asked: Vec<String> = commits.iter().flat_map(|(commit, parents, _)| std::iter::once(commit).chain(parents)).collect::<BTreeSet<_>>().into_iter().cloned().collect();
        let held: BTreeMap<&String, Vec<Vec<FolderAt>>> = asked.iter().zip(objects.folders_in_any_case(&asked, &folders)?).collect();
        let contents = objects.folder_entries(&held.values().flatten().flatten().map(|(_, id)| id.clone()).collect())?;
        let through_links = self.files_through_links(objects, &held, &contents)?;
        let mut pairs_in: BTreeMap<(&[FolderAt], &[Version]), BTreeSet<[Version; 2]>> = BTreeMap::new();
        for (spellings, linked) in held.iter().flat_map(|(commit, folders)| folders.iter().zip(&through_links[*commit])) {
            pairs_in.entry((spellings, linked)).or_insert_with(|| self.pairs_in(spellings, linked, &contents));
        }
        let mut met: BTreeSet<&[Version; 2]> = BTreeSet::new();
        let mut brought = Vec::new();
        for (commit, parents, role) in commits {
            for at in 0..folders.len() {
                let in_commit = |commit: &String| &pairs_in[&(held[commit][at].as_slice(), through_links[commit][at].as_slice())];
                for pair in in_commit(commit).iter().filter(|pair| !parents.iter().any(|parent| in_commit(parent).contains(*pair))) {
                    if met.insert(pair) {
                        brought.push(pair.clone().map(|(path, oid)| Introduced { path, oid, link: false, executable: false, commit: commit.clone(), role: *role }));
                    }
                }
            }
        }
        Some(brought)
    }

    /// Name the files links in some folders of each commit lead to, by the names of the links, for those judged with another one. A link the repository does not hold leads to none.
    fn files_through_links<'c>(&self, objects: &GitRepo<'_>, held: &BTreeMap<&'c String, Vec<Vec<FolderAt>>>, contents: &FolderEntries) -> Option<BTreeMap<&'c String, Vec<Vec<Version>>>> {
        let mut files: BTreeMap<&String, Vec<Vec<Version>>> = held.iter().map(|(commit, folders)| (*commit, vec![Vec::new(); folders.len()])).collect();
        let mut links: Vec<(&String, usize, SurrogateText)> = Vec::new();
        for (commit, folders) in held {
            for (at, spellings) in folders.iter().enumerate() {
                let entries = spellings.iter().flat_map(|(folder, id)| contents[id].iter().map(move |entry| (folder, entry)));
                let linked = entries.filter(|(_, (_, entry))| entry.mode == SYMLINK_MODE).map(|(folder, (name, _))| place_below(folder, name));
                links.extend(linked.filter(|path| self.is_judged_with_another(path)).map(|path| (*commit, at, path)));
            }
        }
        let led_to = objects.led_to_where_held(&links.iter().map(|(commit, _, path)| (commit.to_string(), path.clone())).collect::<Vec<_>>())?;
        for ((commit, at, path), led_to) in links.into_iter().zip(led_to) {
            files.get_mut(commit)?[at].extend(led_to.ok().and_then(|led_to| Some((path, led_to.file()?.clone()))));
        }
        Some(files)
    }

    /// Pair each file of a folder with each file there it is judged beside, given the folder under each spelling of its name and the files
    /// links there lead to.
    fn pairs_in(&self, spellings: &[FolderAt], linked: &[Version], contents: &FolderEntries) -> BTreeSet<[Version; 2]> {
        let entries = spellings.iter().flat_map(|(folder, id)| contents[id].iter().map(move |(name, entry)| (place_below(folder, name), entry)));
        let own = entries.filter(|(_, entry)| entry.is_blob() && entry.mode != SYMLINK_MODE).map(|(path, entry)| (path, &entry.oid));
        let files: BTreeMap<SurrogateText, &String> = own.chain(linked.iter().map(|(path, oid)| (path.clone(), oid))).collect();
        let judged = files.iter().filter(|(path, _)| self.is_judged_beside(path));
        let listed: BTreeSet<SurrogateText> = files.keys().filter(|path| self.is_judged_with_another(path)).cloned().collect();
        let version = |path: &SurrogateText| (path.clone(), files[path].clone());
        judged.flat_map(|(path, _)| self.files_beside(path, &listed).into_iter().filter(|beside| files.contains_key(beside)).map(|beside| [version(path), version(&beside)]).collect::<Vec<_>>()).collect()
    }
}
