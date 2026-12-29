//! Follows a path of a commit or of the index through the links on its way to the file or folder it leads to there, the way opening it would.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use saw_utils::encodings::surrogate_escape::{decoded, encoded};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::GitRepo;
use super::blob_places::{HeldAt, fits_a_question};
use super::places_outside::PlacesOutside;
use super::listed_folders::ListedFolders;
use super::missing_folders::MissingFolders;
use super::spellings::{Spellings, Spelled, SpellingsWanted, other_spellings};
use super::folders::{StoredEntry, folded, place_below, stored_entries_of};
use super::reads::{GITLINK_MODE, ObjectReads, SYMLINK_MODE, TREE_MODE};
use crate::calls::{CAT_FILE_BATCH, CAT_FILE_BATCH_CHECK};
use crate::object_batch::{batch_header, batch_objects};
use crate::working_tree::listed_entries::Entries;

/// The most links one path is followed through, the number Linux follows.
const MOST_LINKS_FOLLOWED: usize = 40;
/// The longest path a link holds on a disk.
const LONGEST_TARGET: usize = 4096;
/// The largest stored link read, its path ending at the first NUL.
const LARGEST_LINK: u64 = 10_000_000;
/// How many paths are followed side by side.
const PATHS_FOLLOWED_AT_ONCE: usize = 5_000;
/// The most ways the versions of a conflict may lead one path.
const MOST_WAYS_FOLLOWED: usize = 1_000;
/// How many folders one question to git names.
const FOLDERS_ASKED: usize = 200;

/// The folder of git's own files, in every checkout and in no commit.
const GIT_FOLDER: &str = ".git";
/// Stands for the id of a folder that a checkout has or can get, whose files no commit of the repository holds.
const HELD_BY_NO_COMMIT: &str = "";

/// Where a path leads in one commit: the place without links, and the id of what lies there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedTo {
    File(SurrogateText, String),
    Folder(SurrogateText, String),
    /// No file or folder of the commit.
    Nothing,
}

impl LedTo {
    /// Give the id of the file led to, None for a folder or nothing.
    pub fn file(&self) -> Option<&String> {
        if let LedTo::File(_, oid) = self { Some(oid) } else { None }
    }
}

/// Where a path leads, or the path of the link on its way whose text the repository does not hold.
pub type Followed = Result<LedTo, SurrogateText>;

/// Where one way of a path leads, with the links it goes through, each by the place and the id it is stored under.
#[derive(Debug, Clone)]
pub struct WayTaken {
    pub led_to: Followed,
    pub links: Vec<(SurrogateText, String)>,
}

/// Where some links lead by their ids, None for one longer than a path can be, nothing for one the repository does not hold.
pub type LinkTexts = HashMap<String, Option<Vec<u8>>>;

/// A name to follow, and whether a link gives it, where a disk that ignores letter case opens it in any.
pub(super) type Name = (Vec<u8>, bool);

/// A name in a stored folder, by the folder's id.
pub(super) type NameIn = (String, Name);

/// The names to look up in some folders, by the id of each.
pub(super) type NamesWanted = BTreeMap<String, BTreeSet<Name>>;

/// What each name looked up stands for: nothing, one entry, or every version a conflict keeps of it.
pub(super) type HeldByName = HashMap<NameIn, Vec<Held>>;

/// The folders a walk looks names up in: those a repository stores, or those of a listing.
pub(super) trait FoldersWalked {
    /// Look some names up in the folders they are asked of, None when it could not.
    fn read_names(&self, wanted: NamesWanted, held: &mut HeldByName) -> Option<()>;
    /// Find the folders that some folders hold under each folded name wanted of them, None when it could not.
    fn read_spellings(&self, wanted: SpellingsWanted, spelled: &mut Spelled) -> Option<()>;
}

/// What a folder holds under a name: the name it is stored under, the mode and the id.
#[derive(Clone)]
pub(super) struct Held {
    pub(super) name: Vec<u8>,
    pub(super) mode: String,
    pub(super) id: String,
}

/// What git has answered while some paths are followed.
#[derive(Default)]
struct Answered {
    held: HeldByName,
    texts: LinkTexts,
    spelled: Spelled,
}

/// What a walk needs before it goes on.
enum Needs {
    Entries(Vec<NameIn>),
    /// One of the versions a conflict keeps of the name it stands at.
    Version(Vec<Held>),
    /// The text of a link, by its id, and the name the link is stored under.
    Text(String, Vec<u8>),
    Spellings(SpellingsWanted),
    /// More spellings of one folder than are followed: the walk gives no answer.
    TooManySpellings,
}

/// One path on its way: the folders above where it stands, by name and id, and the names left.
#[derive(Clone)]
struct Walk {
    root: String,
    above: Vec<(Vec<u8>, String)>,
    /// The names of the folders above where it stands outside the repository, None inside it.
    outside: Option<Vec<Vec<u8>>>,
    /// The names left to follow, the next one last.
    left: Vec<Name>,
    /// The version it takes of the name it stands at.
    version: Option<Held>,
    links: Vec<(SurrogateText, String)>,
    end: Option<LedTo>,
}

impl GitRepo<'_> {
    /// Follow each path in the commit or tree beside it, None when git could not answer for every one.
    pub fn led_to(&self, asked: &[(String, SurrogateText)]) -> Option<Vec<LedTo>> {
        self.led_to_where_held(asked)?.into_iter().map(Result::ok).collect()
    }

    /// Follow each path in the commit or tree beside it, up to a link the repository does not hold. None when git could not answer.
    pub fn led_to_where_held(&self, asked: &[(String, SurrogateText)]) -> Option<Vec<Followed>> {
        let mut led_to = Vec::with_capacity(asked.len());
        let outside = PlacesOutside::new(self);
        for some in asked.chunks(PATHS_FOLLOWED_AT_ONCE) {
            led_to.extend(self.followed_together(some, &outside)?);
        }
        Some(led_to)
    }

    /// Follow each path among the files of a listing, up to a link the repository does not hold, and give every way the versions
    /// of a conflict let it take. None when git could not answer or a path has too many ways to go.
    pub fn led_to_in_a_listing(&self, listed: &Entries, paths: &[SurrogateText]) -> Option<Vec<Vec<WayTaken>>> {
        if paths.is_empty() {
            return Some(Vec::new());
        }
        let folders = ListedFolders::of(listed)?;
        let root = ListedFolders::root();
        let walks = paths.iter().map(|path| Some(Walk::from_root(Some(&root), &encoded(path)?))).collect::<Option<_>>()?;
        self.walked(walks, &PlacesOutside::new(self), &folders)
    }

    /// Follow some paths side by side, each question to git asked for all of them.
    fn followed_together(&self, asked: &[(String, SurrogateText)], outside: &PlacesOutside<'_>) -> Option<Vec<Followed>> {
        let holders: Vec<String> = asked.iter().map(|(holder, _)| holder.clone()).collect::<BTreeSet<_>>().into_iter().collect();
        let roots = self.held_at(&holders, &[SurrogateText::from("")])?;
        let root_of: HashMap<&String, String> = holders.iter().zip(roots).filter_map(|(holder, held)| Some((holder, held.into_iter().next()??))).collect();
        let walks = asked.iter().map(|(holder, path)| Some(Walk::from_root(root_of.get(holder), &encoded(path)?))).collect::<Option<_>>()?;
        self.walked(walks, outside, self)?.into_iter().map(|ways| ways.into_iter().next().map(|way| way.led_to)).collect()
    }

    /// Walk each path to its end, or to each end the versions of a conflict lead to, in the folders given.
    fn walked(&self, walks: Vec<Walk>, outside: &PlacesOutside<'_>, folders: &dyn FoldersWalked) -> Option<Vec<Vec<WayTaken>>> {
        let (mut answered, mut not_held) = (Answered::default(), BTreeSet::new());
        let (mut ends, mut ways) = (vec![Vec::new(); walks.len()], vec![1; walks.len()]);
        let mut on_their_way: Vec<(usize, Walk)> = walks.into_iter().enumerate().collect();
        loop {
            let (mut entries, mut texts, mut spellings, mut waiting) = (NamesWanted::new(), BTreeSet::new(), SpellingsWanted::new(), Vec::new());
            while let Some((path, mut walk)) = on_their_way.pop() {
                match walk.advance(&answered, outside, &self.missing_folders) {
                    None => ends[path].push(WayTaken { led_to: Ok(walk.end.unwrap_or(LedTo::Nothing)), links: walk.links }),
                    Some(Needs::Text(link, name)) if not_held.contains(&link) => ends[path].push(WayTaken { led_to: Err(place_below(&walk.place(), &decoded(&name))), links: walk.links }),
                    Some(Needs::Version(versions)) => {
                        ways[path] += versions.len() - 1;
                        if ways[path] > MOST_WAYS_FOLLOWED {
                            return None;
                        }
                        on_their_way.extend(versions.into_iter().map(|version| (path, Walk { version: Some(version), ..walk.clone() })));
                    }
                    Some(Needs::Entries(keys)) => {
                        keys.into_iter().for_each(|(folder, name)| _ = entries.entry(folder).or_default().insert(name));
                        waiting.push((path, walk));
                    }
                    Some(Needs::Spellings(wanted)) => {
                        wanted.into_iter().for_each(|(folder, names)| spellings.entry(folder).or_default().extend(names));
                        waiting.push((path, walk));
                    }
                    Some(Needs::TooManySpellings) => return None,
                    Some(Needs::Text(link, _)) => {
                        texts.insert(link);
                        waiting.push((path, walk));
                    }
                }
            }
            if waiting.is_empty() {
                return Some(ends);
            }
            on_their_way = waiting;
            answered.texts.extend(self.link_texts(texts.iter().cloned().collect())?);
            not_held.extend(texts.into_iter().filter(|link| !answered.texts.contains_key(link)));
            folders.read_names(entries, &mut answered.held)?;
            folders.read_spellings(spellings, &mut answered.spelled)?;
        }
    }

    /// Name the file each commit holds at each of the paths, or that a link there leads to in the same commit, None when git could
    /// not answer for every one.
    pub fn files_led_to(&self, commits: &[String], paths: &[SurrogateText]) -> Option<Vec<HeldAt>> {
        if commits.is_empty() || paths.is_empty() {
            return Some(vec![Vec::new(); commits.len()]);
        }
        let asked: Vec<(String, SurrogateText)> = commits.iter().flat_map(|commit| paths.iter().map(|path| (commit.clone(), path.clone()))).collect();
        let led_to = self.led_to(&asked)?;
        Some(led_to.chunks(paths.len()).map(|here| here.iter().map(|led_to| led_to.file().cloned()).collect()).collect())
    }

    /// Read where some links lead by their ids, None when git could not answer or a link is too large to read.
    pub fn link_texts(&self, ids: Vec<String>) -> Option<LinkTexts> {
        if ids.is_empty() {
            return Some(LinkTexts::new());
        }
        let sizes = self.blob_sizes(&ids)?;
        if sizes.values().any(|size| *size > LARGEST_LINK) {
            return None;
        }
        let read = self.read_blobs(&ids, LARGEST_LINK, u64::MAX);
        let path_in = |text: Vec<u8>| text.split(|byte| *byte == 0).next().filter(|path| path.len() <= LONGEST_TARGET).map(<[u8]>::to_vec);
        (read.len() == sizes.len()).then(|| read.into_iter().map(|(id, text)| (id, path_in(text))).collect())
    }

    /// Pick the names that are folders in the stored folders they are asked of, each with its id, None when git could not answer.
    fn folders_named(&self, wanted: &NamesWanted) -> Option<Vec<(NameIn, String)>> {
        let asked: Vec<NameIn> = wanted.iter().flat_map(|(folder, names)| names.iter().map(move |name| (folder.clone(), name.clone()))).filter(|(_, (name, _))| fits_a_question(name)).collect();
        if asked.is_empty() {
            return Some(Vec::new());
        }
        let lines: Vec<Vec<u8>> = asked.iter().map(|(folder, (name, _))| [folder.as_bytes(), b":", name].concat()).collect();
        let answered = self.bytes_fed(CAT_FILE_BATCH_CHECK.call(), lines.join(&b'\n'))?;
        let ids: Vec<Option<String>> = answered.strip_suffix(b"\n")?.split(|byte| *byte == b'\n').map(folder_answered).collect();
        (ids.len() == asked.len()).then(|| asked.into_iter().zip(ids).filter_map(|(key, id)| Some((key, id?))).collect())
    }

}

impl FoldersWalked for GitRepo<'_> {
    /// Look some names up in the stored folders they are asked of: a folder by its id alone, anything else read where it is stored.
    fn read_names(&self, mut wanted: NamesWanted, held: &mut HeldByName) -> Option<()> {
        for (key, id) in self.folders_named(&wanted)? {
            wanted.get_mut(&key.0)?.remove(&key.1);
            let folder = Held { name: key.1.0.clone(), mode: TREE_MODE.to_string(), id };
            held.insert(key, vec![folder]);
        }
        wanted.retain(|_, names| !names.is_empty());
        let folders: Vec<&str> = wanted.keys().map(String::as_str).collect();
        for asked in folders.chunks(FOLDERS_ASKED) {
            let objects = batch_objects(&self.bytes_fed(CAT_FILE_BATCH.call(), asked.join("\n").into_bytes())?);
            if objects.len() != asked.len() {
                return None;
            }
            for (id, kind, body, whole) in objects {
                let names = wanted.get(&id).filter(|_| whole && kind == "tree")?;
                let found = names_held(&body, id.len() / 2, names)?;
                held.extend(names.iter().zip(found).map(|(name, found)| ((id.clone(), name.clone()), found.into_iter().collect())));
            }
        }
        Some(())
    }

    fn read_spellings(&self, wanted: SpellingsWanted, spelled: &mut Spelled) -> Option<()> {
        self.stored_spellings(wanted, spelled)
    }
}

/// Tell whether a name at the top of a checkout is the folder of git's own files.
fn is_the_git_folder((name, in_any_case): &Name) -> bool {
    name == GIT_FOLDER.as_bytes() || *in_any_case && folded(&decoded(name)) == GIT_FOLDER
}

/// Read the id of a folder from git's line on an object, None for anything else.
fn folder_answered(line: &[u8]) -> Option<String> {
    batch_header(line).filter(|(id, kind, _)| kind == "tree" && !id.contains(':')).map(|(id, _, _)| id)
}

/// Find each name in a stored folder, one a link gives in other letter case where none is the same. None where the folder is cut off.
fn names_held(body: &[u8], id_bytes: usize, names: &BTreeSet<Name>) -> Option<Vec<Option<Held>>> {
    let wanted: BTreeSet<&[u8]> = names.iter().map(|(name, _)| name.as_slice()).collect();
    let mut same: HashMap<&[u8], Held> = HashMap::new();
    for entry in stored_entries_of(body, id_bytes) {
        let (_, name, _) = entry?;
        if wanted.contains(name) {
            same.insert(name, held_entry(entry?));
        }
    }
    let missing: BTreeSet<String> = names.iter().filter(|(name, in_any_case)| *in_any_case && !same.contains_key(name.as_slice())).map(|(name, _)| folded(&decoded(name))).collect();
    let mut other: HashMap<String, Held> = HashMap::new();
    if !missing.is_empty() {
        for entry in stored_entries_of(body, id_bytes).flatten() {
            let name = folded(&decoded(entry.1));
            if missing.contains(&name) {
                other.entry(name).or_insert_with(|| held_entry(entry));
            }
        }
    }
    let found = |(name, in_any_case): &Name| same.get(name.as_slice()).cloned().or_else(|| other.get(&folded(&decoded(name))).filter(|_| *in_any_case).cloned());
    Some(names.iter().map(found).collect())
}

fn held_entry((mode, name, id): StoredEntry<'_>) -> Held {
    Held { name: name.to_vec(), mode: mode.to_string(), id: id.iter().map(|byte| format!("{byte:02x}")).collect() }
}

impl Walk {
    fn from_root(root: Option<&String>, path: &[u8]) -> Walk {
        let mut walk = Walk { root: root.cloned().unwrap_or_default(), above: Vec::new(), outside: None, left: Vec::new(), version: None, links: Vec::new(), end: root.is_none().then_some(LedTo::Nothing) };
        walk.goes_on_with(path, false);
        walk
    }

    fn goes_on_with(&mut self, path: &[u8], from_a_link: bool) {
        self.left.extend(path.split(|byte| *byte == b'/').rev().map(|name| (name.to_vec(), from_a_link)));
    }

    /// Go on with what git has answered, until the walk ends or needs one more answer.
    fn advance(&mut self, answered: &Answered, outside: &PlacesOutside<'_>, missing_folders: &MissingFolders) -> Option<Needs> {
        while self.end.is_none() {
            if self.outside.is_some() {
                self.advance_outside(outside);
                continue;
            }
            let folder = self.above.last().map_or(&self.root, |(_, id)| id).clone();
            let Some(name) = self.left.last().cloned() else {
                self.end = Some(if folder == HELD_BY_NO_COMMIT { LedTo::Nothing } else { LedTo::Folder(self.place(), folder) });
                break;
            };
            match name.0.as_slice() {
                b"" | b"." => {}
                b".." if self.above.pop().is_some() => {}
                b".." => {
                    self.outside = outside.above_the_repository();
                    self.end = self.outside.is_none().then_some(LedTo::Nothing);
                }
                _ if folder == HELD_BY_NO_COMMIT || self.above.is_empty() && is_the_git_folder(&name) => self.above.push((name.0, HELD_BY_NO_COMMIT.to_string())),
                _ => {
                    let key = (folder, name.clone());
                    let held = match (self.version.take(), answered.held.get(&key)) {
                        (None, None) => return Some(Needs::Entries(vec![key])),
                        (None, Some(versions)) if versions.len() > 1 => return Some(Needs::Version(versions.clone())),
                        (version, held) => version.or_else(|| held?.first().cloned()),
                    };
                    let is_nothing = |held: &Held| held.name != name.0 && self.goes_up_again() && missing_folders.count_other_letters_as_missing();
                    let held = held.filter(|held| !is_nothing(held));
                    let held = if self.goes_no_further(held.as_ref()) && self.may_stand_in_another_spelling(missing_folders) {
                        match self.in_another_spelling(&name, answered, missing_folders) {
                            Ok(other) => other.or(held),
                            Err(needs) => return Some(needs),
                        }
                    } else {
                        held
                    };
                    match held {
                        Some(Held { mode, id, name }) if mode == SYMLINK_MODE => {
                            let Some(text) = answered.texts.get(&id) else {
                                self.version = Some(Held { mode, id: id.clone(), name: name.clone() });
                                return Some(Needs::Text(id, name));
                            };
                            self.links.push((place_below(&self.place(), &decoded(&name)), id));
                            self.follow(text.as_deref());
                            continue;
                        }
                        Some(Held { mode, id, name }) if mode == TREE_MODE => self.above.push((name, id)),
                        Some(Held { mode, name, .. }) if mode == GITLINK_MODE => self.above.push((name, HELD_BY_NO_COMMIT.to_string())),
                        Some(Held { id, name, .. }) if self.left.len() == 1 => {
                            self.above.push((name, String::new()));
                            self.end = Some(LedTo::File(self.place(), id));
                        }
                        None if self.goes_up_again() && missing_folders.let_pass() => self.above.push((name.0, HELD_BY_NO_COMMIT.to_string())),
                        _ => self.end = Some(LedTo::Nothing),
                    }
                }
            }
            self.left.pop();
        }
        None
    }

    /// Tell whether what a folder holds under the next name ends the walk there: nothing, a submodule, or a file with names left after it.
    fn goes_no_further(&self, held: Option<&Held>) -> bool {
        held.is_none_or(|held| held.mode == GITLINK_MODE || (![SYMLINK_MODE, TREE_MODE].contains(&held.mode.as_str()) && self.left.len() > 1))
    }

    /// Tell whether the next name may lie in another spelling of the folder the walk stands in: one a link led into, inside the
    /// commit, on a disk that shows the spellings of a folder as one folder.
    fn may_stand_in_another_spelling(&self, missing_folders: &MissingFolders) -> bool {
        !self.links.is_empty() && !self.above.is_empty() && self.above.iter().all(|(_, id)| id != HELD_BY_NO_COMMIT) && missing_folders.joins_spellings()
    }

    /// Look a name up in the other spellings of the folder the walk stands in, and stand in the one a checkout writes it to last.
    /// None where none holds it.
    fn in_another_spelling(&mut self, name: &Name, answered: &Answered, missing_folders: &MissingFolders) -> Result<Option<Held>, Needs> {
        let others = match other_spellings(&self.root, &self.above, &answered.spelled) {
            Spellings::Found(others) => others,
            Spellings::Needs(wanted) => return Err(Needs::Spellings(wanted)),
            Spellings::TooMany => return Err(Needs::TooManySpellings),
        };
        let keys: Vec<NameIn> = others.iter().filter_map(|above| Some((above.last()?.1.clone(), name.clone()))).collect();
        let unread: Vec<NameIn> = keys.iter().filter(|key| !answered.held.contains_key(*key)).cloned().collect();
        if !unread.is_empty() {
            return Err(Needs::Entries(unread));
        }
        let path_of = |above: &[(Vec<u8>, String)], held: &Held| above.iter().map(|(name, _)| name.as_slice()).chain([held.name.as_slice()]).collect::<Vec<_>>().join(&b'/');
        let found = others.iter().zip(&keys).flat_map(|(above, key)| answered.held[key].iter().map(move |held| (path_of(above, held), above, held)));
        let Some((_, above, held)) = found.max_by(|one, other| one.0.cmp(&other.0)) else { return Ok(None) };
        missing_folders.went_into_another_spelling();
        self.above = above.clone();
        Ok(Some(held.clone()))
    }

    /// Tell whether a name left to follow leads up.
    fn goes_up_again(&self) -> bool {
        self.left.iter().any(|(name, _)| name == b"..")
    }

    /// Take the next name outside the repository, back in where the names are those of the working tree.
    fn advance_outside(&mut self, outside: &PlacesOutside<'_>) {
        let (Some(names), Some((name, _))) = (self.outside.as_mut(), self.left.pop()) else {
            self.end = Some(LedTo::Nothing);
            return;
        };
        match name.as_slice() {
            b"" | b"." => {}
            b".." => _ = names.pop(),
            _ => names.push(name),
        }
        if outside.is_the_repository(names) {
            self.outside = None;
            self.above.clear();
        }
    }

    /// Go on where a link leads, given its text, None for one longer than a path can be.
    fn follow(&mut self, text: Option<&[u8]>) {
        self.left.pop();
        match text {
            Some(target) if !target.is_empty() && self.links.len() <= MOST_LINKS_FOLLOWED => {
                self.outside = target.starts_with(b"/").then(Vec::new);
                self.goes_on_with(target, true);
            }
            _ => self.end = Some(LedTo::Nothing),
        }
    }

    fn place(&self) -> SurrogateText {
        decoded(&self.above.iter().map(|(name, _)| name.as_slice()).collect::<Vec<_>>().join(&b'/'))
    }
}
