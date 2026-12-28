//! Judges the base together with its submodules at the commits it records, and names what only the two together show.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use saw_engine::examiner::folder::FilesThroughLinks;
use saw_engine::planner::{HeldApart, PlannedTarget};
use saw_engine::scan::held_apart;
use saw_git::holds_a_file::repository_around;
use saw_git::working_tree::listed_entries::{Entries, index_entries, tree_entries};
use saw_git::working_tree::write_files::write_files;
use saw_model::finding::Finding;
use saw_platform::files::{is_safe_write_target, path_of_text, path_text, same_place, with_every_folder_there};
use saw_platform::sandbox::paths::real_path;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::{SurrogateText, joined};
use saw_utils::safe_text::plain;
use saw_utils::shell_words::shell_quoted;

use super::build::FixParts;
use super::checkout_files::{LINK, SUBMODULE, place_in, stays_in_a_checkout, stored_files};
use super::engine_reads::FolderScan;
use super::fix_checkout::FixCheckout;
use crate::remediation::Manual;

/// Marks an entry for a submodule that stores a payload.
const IN_A_SUBMODULE: &str = "in-a-submodule";

/// Marks an entry for a file of the base that is a payload together with what a submodule stores.
const WITH_A_SUBMODULE: &str = "with-a-submodule";

/// The longest folder a command names.
const LONGEST_FOLDER: usize = 4096;

/// How many names one text lists.
const NAMES_SHOWN: usize = 5;

/// What the submodules of the base came to: an entry for each with a payload and for each file of the base they give away, the ones left to judge, and whether the scan ended.
#[derive(Default)]
pub(super) struct SubmodulesOfTheBase {
    pub(super) infected: Vec<Manual>,
    left_to_judge: Vec<LeftToJudge>,
    pub(super) unread: bool,
}

/// A submodule whose recorded commit is not on this disk, and whether an update of the submodules brings it.
struct LeftToJudge {
    submodule: SurrogateText,
    comes_with_an_update: bool,
}

impl SubmodulesOfTheBase {
    /// Say how to fix the submodules left to judge, under the name the sentence gives them. None when each was judged.
    pub(super) fn how_to_fix_the_rest(&self, them: &str, base: &str) -> Option<String> {
        let names = |update: bool| some_names(&self.left_to_judge.iter().filter(|left| left.comes_with_an_update == update).map(|left| left.submodule.clone()).collect::<Vec<_>>());
        let ways = [
            (names(true), "run `git submodule update --init --recursive`, then `saw fix` again".to_string()),
            (names(false), format!("run `saw fix` in a new clone of '{base}' made with `git clone --recurse-submodules`")),
        ];
        let said: Vec<String> = ways.into_iter().filter(|(names, _)| !names.is_empty()).map(|(names, way)| format!("To fix {them} too, {way}: {names}")).collect();
        (!said.is_empty()).then(|| said.join(". "))
    }
}

/// A submodule written into the copy of the base: its path there, and its commit.
struct Written {
    submodule: SurrogateText,
    folder: PathBuf,
    kept_in: PathBuf,
    commit: String,
    files: Vec<PathBuf>,
    /// The files the folder cannot hold under their own names.
    held_apart: Vec<HeldApart>,
}

impl Written {
    /// Scan some files of the submodule by itself, those its folder cannot hold read from its repository.
    fn scanned(&self, parts: &FixParts<'_>, files: Vec<PathBuf>) -> FolderScan {
        let copy = PlannedTarget::branch_copy(self.folder.clone(), self.kept_in.clone(), self.commit.clone()).with_files_held_apart(self.held_apart.clone());
        parts.reads.planned(&copy.changes_since(self.commit.clone(), files, Vec::new()), &self.kept_in.display().to_string())
    }
}

/// Write each submodule at its recorded commit into the finished copy of the base, and judge the files of both by every name their links give them too. `known` is what the base has by itself.
pub(super) fn submodules_of_the_base(parts: &FixParts<'_>, repo: &Path, base: &str, copy: &FixCheckout<'_>, known: &[Finding]) -> SubmodulesOfTheBase {
    let root = &copy.folders().first().dir;
    let mut found = SubmodulesOfTheBase::default();
    let mut names: BTreeSet<PathBuf> = BTreeSet::new();
    let mut links = links_of(copy.stored(), None);
    let mut written: Vec<Written> = Vec::new();
    let recorded = recorded_in(copy.stored(), None);
    let here = if recorded.is_empty() || parts.cloned_by_saw { Vec::new() } else { recorded_in(&index_entries(parts.git, repo).unwrap_or_default(), None) };
    let mut ahead: VecDeque<((SurrogateText, String), bool)> = recorded.into_iter().map(|at| (at.clone(), here.contains(&at))).collect();
    while let Some(((submodule, commit), comes_with_an_update)) = ahead.pop_front() {
        let places = own_folder(repo, &submodule).zip(own_folder(root, &submodule));
        let Some((entries, (kept_in, folder))) = places.and_then(|places| Some((written_at(parts, &places.0, &places.1, &commit)?, places))) else {
            found.left_to_judge.push(LeftToJudge { submodule, comes_with_an_update });
            continue;
        };
        ahead.extend(recorded_in(&entries, Some(&submodule)).into_iter().map(|at| (at, comes_with_an_update)));
        let files: Vec<PathBuf> = stored_files(&entries).filter_map(|(name, ..)| path_of_text(name)).collect();
        let held_apart = held_apart(&folder, &entries);
        let is_apart = |name: &SurrogateText| held_apart.iter().any(|file| file.path == *name);
        names.extend(stored_files(&entries).filter(|(name, ..)| !is_apart(name)).filter_map(|(name, ..)| path_of_text(&below(Some(&submodule), name))));
        links.extend(links_of(&entries, Some(&submodule)));
        written.push(Written { submodule, folder, kept_in, commit, files, held_apart });
    }
    if written.iter().all(|at| at.files.is_empty()) {
        return found;
    }
    names.extend(names_through_links(root, links));
    names.extend(stored_files(copy.stored()).filter_map(|(name, ..)| path_of_text(name)));
    let target = PlannedTarget { include_only: Some(parts.reads.read_among(names)), ..copy.planned_as_pushed() };
    let scan = parts.reads.planned(&target, &repo.display().to_string());
    found.unread = scan.error_besides_unchecked_merges();
    let is_among = |found: &[Finding], finding: &Finding| found.iter().any(|one| one.path == finding.path && one.signature_id == finding.signature_id);
    let mut confirmed: Vec<Finding> = scan.confirmed().into_iter().filter(|finding| !is_among(known, finding)).collect();
    for at in written.iter().filter(|at| !at.held_apart.is_empty()) {
        let alone = at.scanned(parts, at.files.clone());
        found.unread |= alone.error_besides_unchecked_merges();
        let named = alone.confirmed().into_iter().map(|finding| Finding { path: below(Some(&at.submodule), &finding.path), ..finding });
        let is_read = |finding: &Finding| !parts.reads.read_among(path_of_text(&finding.path)).is_empty();
        let more: Vec<Finding> = named.filter(|finding| is_read(finding) && !is_among(&confirmed, finding)).collect();
        confirmed.extend(more);
    }
    found.infected = entries_for(parts, &confirmed, root, &written, base);
    found
}

/// List the submodules some entries record, by their path and commit.
fn recorded_in(entries: &Entries, folder: Option<&SurrogateText>) -> Vec<(SurrogateText, String)> {
    let recorded = entries.iter().filter_map(|(name, listed)| listed.iter().find(|(mode, _)| mode == SUBMODULE).map(|(_, commit)| (name, commit)));
    recorded.map(|(name, commit)| (below(folder, name), commit.clone())).collect()
}

fn below(folder: Option<&SurrogateText>, name: &SurrogateText) -> SurrogateText {
    folder.map_or_else(|| name.clone(), |folder| joined([folder.view(), name.view()], "/"))
}

/// The folder of a submodule in a checkout, None for a path that leaves the checkout or goes through a link.
fn own_folder(checkout: &Path, submodule: &SurrogateText) -> Option<PathBuf> {
    let folder = place_in(checkout, submodule).filter(|_| stays_in_a_checkout(submodule))?;
    is_safe_write_target(&folder, checkout).then_some(folder)
}

/// Write the files of a commit of the repository in one folder into another that holds nothing yet, giving what the commit stores. None when that repository is not there or lacks the commit.
fn written_at(parts: &FixParts<'_>, from: &Path, to: &Path, commit: &str) -> Option<Entries> {
    repository_around(from).filter(|around| same_place(around, from))?;
    let entries = tree_entries(parts.git, from, commit)?;
    if !entries.keys().all(stays_in_a_checkout) {
        return None;
    }
    let files: Vec<Vec<u8>> = stored_files(&entries).map(|(name, ..)| encoded(name)).collect::<Option<_>>()?;
    std::fs::create_dir_all(to).ok()?;
    let is_empty = std::fs::read_dir(to).ok()?.next().is_none();
    (is_empty && (files.is_empty() || write_files(parts.git, parts.scratch, from, to, commit, &files))).then_some(entries)
}

/// List the links some entries store, by their path.
fn links_of(entries: &Entries, folder: Option<&SurrogateText>) -> Vec<PathBuf> {
    stored_files(entries).filter(|(_, mode, _)| *mode == LINK).filter_map(|(name, ..)| path_of_text(&below(folder, name))).collect()
}

/// Name the files a tool reads through each link.
fn names_through_links(root: &Path, links: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut listing = FilesThroughLinks::below(root);
    links.into_iter().flat_map(|link| if with_every_folder_there(&root.join(&link)).is_dir() { listing.of(&link).unwrap_or_default() } else { vec![link] }).collect()
}

/// Give an entry for each submodule that holds the file of a finding: one for those a fix of the submodule finds, and one for those only a name outside it gives away.
fn entries_for(parts: &FixParts<'_>, confirmed: &[Finding], root: &Path, written: &[Written], base: &str) -> Vec<Manual> {
    let mut by_submodule: BTreeMap<&SurrogateText, (&Written, Vec<Held<'_>>)> = BTreeMap::new();
    let mut of_the_base: BTreeMap<PathBuf, Vec<&Finding>> = BTreeMap::new();
    for finding in confirmed {
        let Some(file) = place_in(root, &finding.path).map(|place| real_path(&place)) else { continue };
        let holding = written.iter().filter_map(|at| Some((at, file.strip_prefix(real_path(&at.folder)).ok()?)));
        if let Some((at, inside)) = holding.min_by_key(|(_, inside)| inside.components().count()) {
            by_submodule.entry(&at.submodule).or_insert((at, Vec::new())).1.push(Held { finding, inside: inside.to_path_buf() });
        } else if let Ok(inside) = file.strip_prefix(real_path(root)) {
            of_the_base.entry(inside.to_path_buf()).or_default().push(finding);
        }
    }
    let of_the_base = of_the_base.into_iter().filter_map(|(file, findings)| entry_with_a_submodule(&path_text(&file), &findings, base));
    let in_submodules = by_submodule.into_values().flat_map(|(at, held)| {
        let found_there = confirmed_on_its_own(parts, at, &held);
        let (repaired_there, left): (Vec<Held<'_>>, Vec<Held<'_>>) = held.into_iter().partition(|held| held.names_in(&at.submodule).any(|name| found_there.contains(&name)));
        [entry_for(at, &repaired_there, action_there(at, &repaired_there, base)), entry_for(at, &left, action_by_hand(at, &left, base))].into_iter().flatten()
    });
    in_submodules.chain(of_the_base).collect()
}

/// Give the entry for a file of the base that only the submodules make a payload.
fn entry_with_a_submodule(file: &SurrogateText, findings: &[&Finding], base: &str) -> Option<Manual> {
    let opened: BTreeSet<SurrogateText> = findings.iter().map(|finding| finding.path.clone()).filter(|name| name != file).collect();
    let opened_as = if opened.is_empty() { String::new() } else { format!(" It is opened as {}.", some_names(&opened.into_iter().collect::<Vec<_>>())) };
    let action = format!("'{base}' stores this file, and what a submodule of '{base}' stores makes a tool run it. Read it, and remove it from '{base}' when nothing there needs it.{opened_as}");
    Some(Manual { path: file.clone(), signature_id: findings.first()?.signature_id.clone(), reason: WITH_A_SUBMODULE.to_string(), action: SurrogateText::from(action), line: None })
}

/// A finding whose file a submodule holds, and the path of the file in it.
struct Held<'a> {
    finding: &'a Finding,
    inside: PathBuf,
}

impl Held<'_> {
    /// Name the file from inside the submodule, by its own path and by the finding's where that leads through the submodule.
    fn names_in(&self, submodule: &SurrogateText) -> impl Iterator<Item = PathBuf> + use<> {
        let named = path_of_text(&self.finding.path).zip(path_of_text(submodule)).and_then(|(name, submodule)| name.strip_prefix(submodule).map(Path::to_path_buf).ok());
        [self.inside.clone()].into_iter().chain(named)
    }
}

/// List the files with a payload that a fix run in the submodule finds.
fn confirmed_on_its_own(parts: &FixParts<'_>, at: &Written, held: &[Held<'_>]) -> BTreeSet<PathBuf> {
    let names: BTreeSet<PathBuf> = held.iter().flat_map(|held| held.names_in(&at.submodule)).collect();
    at.scanned(parts, names.into_iter().collect()).confirmed().iter().filter_map(|finding| path_of_text(&finding.path)).collect()
}

fn entry_for(at: &Written, held: &[Held<'_>], action: String) -> Option<Manual> {
    let first = held.first()?;
    Some(Manual { path: at.submodule.clone(), signature_id: first.finding.signature_id.clone(), reason: IN_A_SUBMODULE.to_string(), action: SurrogateText::from(action), line: None })
}

/// Say how a fix run in the submodule repairs it.
fn action_there(at: &Written, held: &[Held<'_>], base: &str) -> String {
    let names: BTreeSet<SurrogateText> = held.iter().map(|held| held.finding.path.clone()).collect();
    let folder = path_text(&at.kept_in);
    let shown = plain(&folder, LONGEST_FOLDER);
    let run = if folder == SurrogateText::from(shown.as_str()) { format!("Run `saw fix --path {}`", shell_quoted(&shown)) } else { "Run `saw fix` in its folder".to_string() };
    format!("'{base}' records this submodule at a commit that stores {}. {run}, then record its repaired commit in '{base}'.", some_names(&names.into_iter().collect::<Vec<_>>()))
}

/// Say what to do about files that are a payload only by a name outside the submodule.
fn action_by_hand(at: &Written, held: &[Held<'_>], base: &str) -> String {
    let files: BTreeSet<SurrogateText> = held.iter().map(|held| below(Some(&at.submodule), &path_text(&held.inside))).collect();
    let opened: BTreeSet<SurrogateText> = held.iter().map(|held| held.finding.path.clone()).filter(|name| !files.contains(name)).collect();
    let opened_as = if opened.is_empty() { String::new() } else { format!(", which a tool opens as {}", some_names(&opened.into_iter().collect::<Vec<_>>())) };
    format!(
        "'{base}' records this submodule at a commit that stores {}{opened_as}. Read it, take it out of the submodule when nothing there needs it, then record that commit in '{base}'.",
        some_names(&files.into_iter().collect::<Vec<_>>())
    )
}

/// Tell whether an entry is about a file a submodule stores.
pub(super) fn is_in_a_submodule(entry: &Manual) -> bool {
    entry.reason == IN_A_SUBMODULE
}

/// Give an entry in the words of a pull request, one for a submodule without the names of its files.
pub fn told_in_a_pull_request(entry: &Manual) -> Manual {
    let action = match entry.reason.as_str() {
        IN_A_SUBMODULE => "The commit recorded for this submodule stores a payload. Repair it in the submodule's own repository, then record that commit here.",
        WITH_A_SUBMODULE => "What a submodule stores makes a tool run this file. Read it, and remove it when nothing here needs it.",
        _ => return entry.clone(),
    };
    Manual { action: SurrogateText::from(action), ..entry.clone() }
}

/// List the first few names, and how many more there are.
fn some_names(names: &[SurrogateText]) -> String {
    let shown: Vec<String> = names.iter().take(NAMES_SHOWN).map(|name| plain(name, 200)).collect();
    let more = names.len().saturating_sub(NAMES_SHOWN);
    if more == 0 { shown.join(", ") } else { format!("{} and {more} more", shown.join(", ")) }
}
