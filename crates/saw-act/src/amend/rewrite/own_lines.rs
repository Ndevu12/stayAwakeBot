//! The settings a rewrite leaves as they are: the operator's own line, in each commit where no malware lies beside it.

use std::collections::{BTreeMap, BTreeSet};

use saw_git::history::reads::{Entry, ObjectReads, SYMLINK_MODE};
use saw_git::history_tips::branches::listed_branch_refs;
use saw_git::merge::Unread;
use saw_git::pushed::{Introduced, Role};
use saw_git::write::rebuild::ordered_graph;
use saw_model::finding::Confidence;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::invocation::folder_of;

use super::line_origins::{Line, Whose, whose_lines};
use super::past::History;
use super::plan_state::{At, Plan};
use crate::amend::history::{Version, every_copy, naming_unread};
use crate::amend::plan::TextCheck;

/// The commits that keep a repaired file's text, and the blobs they hold.
#[derive(Debug, Clone, Default)]
pub struct KeptText {
    pub commits: BTreeSet<String>,
    pub blobs: BTreeSet<String>,
}

/// Keep the text of each file judged beside another one, under its own path or a name a link gives it, in the commits that hold the operator's own line.
pub fn keep_the_operators_lines(at: &At<'_, '_, '_>, plan: &mut Plan<'_>, history: &History<'_>) {
    let payloads = &history.payloads;
    let mut known = plan.every_planned_path();
    let linked = at.linked.clone().and(&payloads.linked);
    known.extend(payloads.judged.iter().chain(&payloads.confirmed).chain(&history.decided).map(|(path, _)| path.clone()));
    for (path, carries) in plan.clean.iter().map(|(path, step)| (path.clone(), step.carries.clone())).collect::<Vec<_>>() {
        let names = std::iter::once(&path).chain(linked.names_of(&path));
        let read: Vec<Named> = names.map(|name| Named { name: name.clone(), beside: at.reading.scan.read_beside(name, &known).into_iter().collect() }).filter(|named| !named.beside.is_empty()).collect();
        if read.is_empty() {
            continue;
        }
        let holders = plan.clean_holders.get(&path).cloned().unwrap_or_default();
        let settings = Settings { at, path: &path, names: &read, carries: &carries };
        let Some(mut whose) = naming_unread(&mut plan.unread, || settings.whose_line(&holders)) else { continue };
        if whose.kept.commits.is_empty() {
            continue;
        }
        if !history.cleaned_at_head.contains(&path) {
            whose.arrivals.retain(|sha| payloads.region.contains_key(sha));
        }
        plan.keep_text(&path, whose.kept, whose.arrivals);
    }
}

/// A name a tool opens the file by, with the files read beside it there.
struct Named {
    name: SurrogateText,
    beside: Vec<SurrogateText>,
}

/// What one commit holds: the file and the folders, and for each name the file it leads to with the files beside it, through links too.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Held {
    here: Vec<Option<String>>,
    by_name: Vec<Vec<Option<String>>>,
}

impl Held {
    /// The id of the file itself.
    fn own(&self) -> Option<&str> {
        self.here[0].as_deref()
    }
}

/// One file judged beside others, with the check of the line its repair takes out.
struct Settings<'c, 'h, 'a, 'r, 't> {
    at: &'c At<'h, 'a, 'r>,
    path: &'c SurrogateText,
    names: &'c [Named],
    carries: &'c TextCheck<'t>,
}

impl Settings<'_, '_, '_, '_, '_> {
    /// Tell whose line each commit the branches and the holders reach has, keeping nothing where the file is malware in none of them.
    fn whose_line(&self, holders: &BTreeSet<String>) -> Result<Whose, Unread> {
        let branches = listed_branch_refs(self.at.view).ok_or_else(|| Unread("the branches of this repository".into()))?;
        let tips: BTreeSet<String> = branches.into_iter().map(|(_, _, tip)| tip).chain(holders.iter().cloned()).collect();
        let graph = ordered_graph(self.at.run.git, self.at.run.repo, &tips.into_iter().collect::<Vec<_>>()).ok_or_else(|| Unread("the history of this repository".into()))?;
        let commits: Vec<String> = graph.iter().map(|(commit, _)| commit.clone()).collect();
        let opened = || self.names.iter().flat_map(|named| std::iter::once(&named.name).chain(&named.beside));
        let paths: Vec<SurrogateText> = std::iter::once(self.path.clone()).chain(std::iter::once(self.path).chain(opened()).map(|path| folder_of(path.view()))).collect();
        let held = self.at.objects.held_at(&commits, &paths).ok_or_else(|| self.unread())?;
        let led_to = self.at.objects.files_led_to(&commits, &opened().cloned().collect::<Vec<_>>()).ok_or_else(|| self.unread())?;
        let by_name = |led_to: Vec<Option<String>>| {
            let mut led_to = led_to.into_iter();
            self.names.iter().map(|named| led_to.by_ref().take(1 + named.beside.len()).collect()).collect()
        };
        let held: Vec<Held> = held.into_iter().zip(led_to).map(|(here, led_to)| Held { here, by_name: by_name(led_to) }).collect();
        let versions: Vec<Option<&str>> = held.iter().map(Held::own).collect();
        Ok(self.lines(&commits, &held)?.map(|lines| whose_lines(&graph, &lines, &versions)).unwrap_or_default())
    }

    /// Read what each commit holds, None when the file is malware in none.
    fn lines(&self, commits: &[String], held: &[Held]) -> Result<Option<Vec<Line>>, Unread> {
        let mut read: BTreeMap<&Held, Line> = BTreeMap::new();
        let mut malware_beside = None;
        for (commit, here) in commits.iter().zip(held) {
            if read.contains_key(here) {
                continue;
            }
            let (line, beside) = self.line_in(commit, here)?;
            if line == Line::Infected && malware_beside.is_none() {
                malware_beside = beside.filter(|(name, files)| !files.is_empty() && self.confirmed_with(name, here.own(), &[]) == Some(false));
            }
            read.insert(here, line);
        }
        if !read.values().any(|line| *line == Line::Infected) {
            return Ok(None);
        }
        let mut harmless: BTreeMap<Option<&str>, bool> = BTreeMap::new();
        let mut lines = Vec::with_capacity(held.len());
        for here in held {
            let (line, own) = (read[here], here.own());
            if matches!(line, Line::BesideClean | Line::Alone | Line::Unsure) && !harmless.contains_key(&own) {
                harmless.insert(own, malware_beside.as_ref().is_some_and(|(name, malware)| self.confirmed_with(name, own, malware) == Some(false)));
            }
            lines.push(if line != Line::Infected && harmless.get(&own) == Some(&true) { Line::Harmless } else { line });
        }
        Ok(Some(lines))
    }

    /// Read the file one commit holds beside the files there under each name that leads to it. Gives the worst of them, with that name and files.
    fn line_in<'n>(&'n self, commit: &str, held: &Held) -> Result<(Line, Option<(&'n SurrogateText, Vec<Version>)>), Unread> {
        let paths: Vec<SurrogateText> = std::iter::once(self.path).chain(self.names.iter().flat_map(|named| &named.beside)).cloned().collect();
        let entries: BTreeMap<SurrogateText, Entry> = self.at.objects.entries_at(commit, Some(&paths)).ok_or_else(|| self.unread())?.into_iter().collect();
        let Some(own) = entries.get(self.path).filter(|entry| entry.is_blob() && entry.mode != SYMLINK_MODE) else { return Ok((Line::Absent, None)) };
        if !(self.carries)(&self.at.objects.blob_text(&own.oid).ok_or_else(|| self.unread())?) {
            return Ok((Line::Absent, None));
        }
        let mut worst = (Line::Alone, None);
        for (Named { name, beside }, led_to) in self.names.iter().zip(&held.by_name).filter(|(_, led_to)| led_to[0].as_ref() == Some(&own.oid)) {
            let files: Vec<Version> = beside.iter().zip(&led_to[1..]).filter_map(|(path, file)| Some((path.clone(), file.clone()?))).collect();
            let is_beside_a_link = beside.iter().any(|path| entries.get(path).is_some_and(|entry| entry.mode == SYMLINK_MODE));
            let line = match self.confirmed_with(name, Some(&own.oid), &files) {
                Some(true) => return Ok((Line::Infected, Some((name, files)))),
                None => Line::Unsure,
                Some(false) if files.is_empty() || is_beside_a_link => Line::Alone,
                Some(false) => Line::BesideClean,
            };
            if line == Line::Unsure || worst.0 == Line::Alone {
                worst = (line, Some((name, files)));
            }
        }
        Ok(worst)
    }

    /// Tell whether saw confirms a version of the file, read under a name beside some others, None when it did not read one of them whole.
    fn confirmed_with(&self, name: &SurrogateText, oid: Option<&str>, files: &[Version]) -> Option<bool> {
        let oid = oid?;
        let version = |path: &SurrogateText, oid: &str| Introduced { path: path.clone(), oid: oid.to_string(), link: false, executable: false, commit: String::new(), role: Role::History };
        let versions: Vec<Introduced> = std::iter::once(version(name, oid)).chain(files.iter().map(|(path, oid)| version(path, oid))).collect();
        let scanned = self.at.reading.scan.scan(self.at.run.repo, self.at.run.display, &versions);
        if scanned.findings.iter().any(|(finding, place)| *place == Some(0) && finding.confidence == Confidence::Confirmed && !finding.advisory_only) {
            return Some(true);
        }
        (scanned.unread.is_empty() && scanned.in_part.is_empty() && scanned.outside_git.is_empty()).then_some(false)
    }

    fn unread(&self) -> Unread {
        Unread(every_copy(self.path))
    }
}
