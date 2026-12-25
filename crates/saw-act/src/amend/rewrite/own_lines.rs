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

/// Keep the text of each file judged beside another one in the commits that hold the operator's own line.
pub fn keep_the_operators_lines(at: &At<'_, '_, '_>, plan: &mut Plan<'_>, history: &History<'_>) {
    let payloads = &history.payloads;
    let mut known = plan.every_planned_path();
    known.extend(payloads.judged.iter().chain(&payloads.confirmed).chain(&history.decided).map(|(path, _)| path.clone()));
    for (path, carries) in plan.clean.iter().map(|(path, step)| (path.clone(), step.carries.clone())).collect::<Vec<_>>() {
        let beside: Vec<SurrogateText> = at.reading.scan.read_beside(&path, &known).into_iter().collect();
        if beside.is_empty() {
            continue;
        }
        let holders = plan.clean_holders.get(&path).cloned().unwrap_or_default();
        let settings = Settings { at, path: &path, beside: &beside, carries: &carries };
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

/// What one commit holds: the file and the folders, and the files beside it, through links too.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Held {
    here: Vec<Option<String>>,
    beside: Vec<Option<String>>,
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
    beside: &'c [SurrogateText],
    carries: &'c TextCheck<'t>,
}

impl Settings<'_, '_, '_, '_, '_> {
    /// Tell whose line each commit the branches and the holders reach has, keeping nothing where the file is malware in none of them.
    fn whose_line(&self, holders: &BTreeSet<String>) -> Result<Whose, Unread> {
        let branches = listed_branch_refs(self.at.view).ok_or_else(|| Unread("the branches of this repository".into()))?;
        let tips: BTreeSet<String> = branches.into_iter().map(|(_, _, tip)| tip).chain(holders.iter().cloned()).collect();
        let graph = ordered_graph(self.at.run.git, self.at.run.repo, &tips.into_iter().collect::<Vec<_>>()).ok_or_else(|| Unread("the history of this repository".into()))?;
        let commits: Vec<String> = graph.iter().map(|(commit, _)| commit.clone()).collect();
        let paths: Vec<SurrogateText> = std::iter::once(self.path.clone()).chain([self.path].into_iter().chain(self.beside).map(|path| folder_of(path.view()))).collect();
        let held = self.at.objects.held_at(&commits, &paths).ok_or_else(|| self.unread())?;
        let beside = self.at.objects.files_led_to(&commits, self.beside).ok_or_else(|| self.unread())?;
        let held: Vec<Held> = held.into_iter().zip(beside).map(|(here, beside)| Held { here, beside }).collect();
        let versions: Vec<Option<&str>> = held.iter().map(Held::own).collect();
        Ok(self.lines(&commits, &held)?.map(|lines| whose_lines(&graph, &lines, &versions)).unwrap_or_default())
    }

    /// Read what each commit holds, None when the file is malware in none.
    fn lines(&self, commits: &[String], held: &[Held]) -> Result<Option<Vec<Line>>, Unread> {
        let mut read: BTreeMap<&Held, (Line, Vec<Version>)> = BTreeMap::new();
        let mut malware_beside = None;
        for (commit, here) in commits.iter().zip(held) {
            if read.contains_key(here) {
                continue;
            }
            let (line, files) = self.line_in(commit, &here.beside)?;
            if line == Line::Infected && malware_beside.is_none() && !files.is_empty() && self.confirmed_with(here.own(), &[]) == Some(false) {
                malware_beside = Some(files.clone());
            }
            read.insert(here, (line, files));
        }
        if !read.values().any(|(line, _)| *line == Line::Infected) {
            return Ok(None);
        }
        let mut harmless: BTreeMap<Option<&str>, bool> = BTreeMap::new();
        let mut lines = Vec::with_capacity(held.len());
        for here in held {
            let (line, own) = (read[here].0, here.own());
            if matches!(line, Line::BesideClean | Line::Alone | Line::Unsure) && !harmless.contains_key(&own) {
                harmless.insert(own, malware_beside.as_ref().is_some_and(|malware| self.confirmed_with(own, malware) == Some(false)));
            }
            lines.push(if line != Line::Infected && harmless.get(&own) == Some(&true) { Line::Harmless } else { line });
        }
        Ok(Some(lines))
    }

    /// Read the file one commit holds, with the files beside it, given the file at each path beside it or the one a link there leads to.
    fn line_in(&self, commit: &str, led_to: &[Option<String>]) -> Result<(Line, Vec<Version>), Unread> {
        let paths: Vec<SurrogateText> = std::iter::once(self.path.clone()).chain(self.beside.iter().cloned()).collect();
        let entries: BTreeMap<SurrogateText, Entry> = self.at.objects.entries_at(commit, Some(&paths)).ok_or_else(|| self.unread())?.into_iter().collect();
        let Some(own) = entries.get(self.path).filter(|entry| entry.is_blob() && entry.mode != SYMLINK_MODE) else { return Ok((Line::Absent, Vec::new())) };
        if !(self.carries)(&self.at.objects.blob_text(&own.oid).ok_or_else(|| self.unread())?) {
            return Ok((Line::Absent, Vec::new()));
        }
        let beside = || self.beside.iter().zip(led_to).filter(|(path, _)| entries.contains_key(*path));
        let files: Vec<Version> = beside().filter_map(|(path, file)| Some((path.clone(), file.clone()?))).collect();
        let is_beside_a_link = beside().any(|(path, _)| entries[path].mode == SYMLINK_MODE);
        let line = match self.confirmed_with(Some(&own.oid), &files) {
            Some(true) => Line::Infected,
            None => Line::Unsure,
            Some(false) if files.is_empty() || is_beside_a_link => Line::Alone,
            Some(false) => Line::BesideClean,
        };
        Ok((line, files))
    }

    /// Tell whether saw confirms a version of the file beside some others, None when it did not read one of them whole.
    fn confirmed_with(&self, oid: Option<&str>, files: &[Version]) -> Option<bool> {
        let oid = oid?;
        let version = |path: &SurrogateText, oid: &str| Introduced { path: path.clone(), oid: oid.to_string(), link: false, executable: false, commit: String::new(), role: Role::History };
        let versions: Vec<Introduced> = std::iter::once(version(self.path, oid)).chain(files.iter().map(|(path, oid)| version(path, oid))).collect();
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
