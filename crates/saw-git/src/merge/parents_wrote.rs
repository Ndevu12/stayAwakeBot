//! Answers whether a file a merge's parents changed since their merge base holds a piece of text,
//! ignoring case and spacing.

use std::cell::RefCell;
use std::collections::BTreeMap;

use crate::history::reads::ObjectReads;
use saw_utils::characters::{casefold, is_space};
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::merge::{Limits, ReadBudget, Unread, read_versions};
use saw_utils::characters::first_characters;

/// The files a question is asked about: each path it accepts, or None for every file. A name that
/// holds bytes that are not UTF-8 is asked with each such byte as U+FFFD: a file glob reads that as
/// it reads the lone surrogate main holds, since no glob a signature carries names either.
pub type Scope<'a> = Option<&'a dyn Fn(&str) -> bool>;

/// Fold text's case and collapse its spacing, so a line re-wrapped or re-cased compares equal. Takes
/// the text as code points. Returns the folded code points.
pub fn loosely(points: &[u32]) -> Vec<u32> {
    let space = |point: u32| char::from_u32(point).is_some_and(is_space);
    let mut collapsed: Vec<u32> = Vec::with_capacity(points.len());
    let mut in_space = false;
    for &point in points {
        if space(point) {
            if !in_space {
                collapsed.push(u32::from(' '));
            }
            in_space = true;
            continue;
        }
        in_space = false;
        collapsed.push(point);
    }
    let start = collapsed.iter().position(|point| !space(*point)).unwrap_or(collapsed.len());
    let end = collapsed.iter().rposition(|point| !space(*point)).map_or(start, |at| at + 1);
    let mut folded = Vec::with_capacity(end - start);
    for &point in &collapsed[start..end] {
        match char::from_u32(point) {
            Some(ch) => folded.extend(casefold(ch.encode_utf8(&mut [0; 4])).chars().map(u32::from)),
            None => folded.push(point),
        }
    }
    folded
}

/// Fold text loosely. Takes the text. Returns it folded.
fn loosely_text(text: &str) -> String {
    loosely(&text.chars().map(u32::from).collect::<Vec<_>>()).into_iter().filter_map(char::from_u32).collect()
}

/// Each parent with the paths it changed since the merge base, None for every file it stores.
type ChangedPaths = Vec<(String, Option<Vec<SurrogateText>>)>;

/// Each question asked, by scope and loosely folded text, with its answer.
type Answers = Vec<((String, Vec<u32>), bool)>;

/// Answers, for one merge, whether a file its parents changed holds a text: lists what the parents
/// changed once, reads each scope's files once, answers each text once per scope, and fails every
/// question about a scope whose files could not all be read.
pub struct ParentsWrote<'a> {
    reads: &'a dyn ObjectReads,
    parents: Vec<String>,
    limits: &'a Limits,
    budget: &'a ReadBudget,
    changed: RefCell<Option<ChangedPaths>>,
    held: RefCell<BTreeMap<String, String>>,
    missed: RefCell<BTreeMap<String, Unread>>,
    left_unasked: RefCell<Option<Unread>>,
    answers: RefCell<Answers>,
}

impl<'a> ParentsWrote<'a> {
    /// Make the answers for one merge. Takes the reads, the merge's parents, the limits and the
    /// scan's budget. Returns them, nothing read yet.
    pub fn new(reads: &'a dyn ObjectReads, parents: &[String], limits: &'a Limits, budget: &'a ReadBudget) -> ParentsWrote<'a> {
        ParentsWrote {
            reads,
            parents: parents.to_vec(),
            limits,
            budget,
            changed: RefCell::new(None),
            held: RefCell::new(BTreeMap::new()),
            missed: RefCell::new(BTreeMap::new()),
            left_unasked: RefCell::new(None),
            answers: RefCell::new(Vec::new()),
        }
    }

    /// Tell whether a file a parent changed, among those a scope accepts, holds a text. Takes the
    /// text, the scope and the name the scope is kept under. Returns the answer, or what could not
    /// be read.
    pub fn holds(&self, text: &SurrogateText, scope: Scope<'_>, key: &str) -> Result<bool, Unread> {
        if let Some(missed) = self.missed.borrow().get(key) {
            return Err(missed.clone());
        }
        let wanted = loosely(&text.code_points());
        let asked = (key.to_string(), wanted);
        if let Some((_, answer)) = self.answers.borrow().iter().find(|(known, _)| *known == asked) {
            return Ok(*answer);
        }
        if self.answers.borrow().len() >= self.limits.parent_searches {
            let missed = Unread("the texts a merge's parents wrote".to_string());
            self.left_unasked.borrow_mut().get_or_insert_with(|| missed.clone());
            return Err(missed);
        }
        if !self.held.borrow().contains_key(key) {
            match self.read(scope) {
                Ok(texts) => {
                    self.held.borrow_mut().insert(key.to_string(), texts.iter().map(|text| loosely_text(text)).collect::<Vec<_>>().join("\0"));
                }
                Err(missed) => {
                    self.missed.borrow_mut().insert(key.to_string(), missed.clone());
                    return Err(missed);
                }
            }
        }
        let wanted: Option<String> = asked.1.iter().map(|point| char::from_u32(*point)).collect();
        let answer = wanted.is_some_and(|wanted| !wanted.is_empty() && self.held.borrow()[key].contains(&wanted));
        self.answers.borrow_mut().push((asked, answer));
        Ok(answer)
    }

    /// List what the parents wrote that a question asked could not be answered from, each once.
    pub fn unread(&self) -> Vec<Unread> {
        let mut unread: Vec<Unread> = self.missed.borrow().values().cloned().collect();
        if let Some(missed) = self.left_unasked.borrow().clone().filter(|missed| !unread.contains(missed)) {
            unread.push(missed);
        }
        unread
    }

    /// Read the texts of the files the parents changed that a scope accepts. Takes the scope.
    /// Returns the texts, or what could not be read.
    fn read(&self, scope: Scope<'_>) -> Result<Vec<String>, Unread> {
        if self.changed.borrow().is_none() {
            let changed = changed_since_merge_base(self.reads, &self.parents)?;
            *self.changed.borrow_mut() = Some(changed);
        }
        let changed = self.changed.borrow().clone().unwrap_or_default();
        let mut texts: Vec<String> = Vec::new();
        for (parent, paths) in changed {
            let paths = match paths {
                Some(paths) => paths,
                None => {
                    let Some(listed) = self.reads.entries_at(&parent, None) else {
                        return Err(Unread(format!("the files of {}", first_characters(&parent, 12))));
                    };
                    let mut every: Vec<SurrogateText> = listed.into_iter().map(|(path, _)| path).collect();
                    every.sort_by_cached_key(SurrogateText::code_points);
                    every
                }
            };
            let chosen: Vec<SurrogateText> = paths.into_iter().filter(|path| scope.is_none_or(|accepts| accepts(&path.with_surrogates_replaced()))).collect();
            if texts.len() + chosen.len() > self.limits.parent_files {
                return Err(Unread(format!("the files {} changed", first_characters(&parent, 12))));
            }
            texts.extend(read_versions(self.reads, &parent, Some(&chosen), self.limits, self.budget)?.into_iter().map(|(_, text)| text));
        }
        Ok(texts)
    }
}

/// List the files each of a merge's parents changed since their merge base. Takes the reads and
/// the parents. Returns each parent with its paths sorted, or None for every file it stores when
/// the parents share no merge base, or what could not be listed.
fn changed_since_merge_base(reads: &dyn ObjectReads, parents: &[String]) -> Result<ChangedPaths, Unread> {
    let base = reads.merge_base(parents);
    let mut changed = Vec::new();
    for parent in parents {
        if base.is_empty() {
            changed.push((parent.clone(), None));
            continue;
        }
        let Some(paths) = reads.changed_paths(&base, parent, "AM") else {
            return Err(Unread(format!("what {} changes", first_characters(parent, 12))));
        };
        changed.push((parent.clone(), Some(paths.into_iter().collect())));
    }
    Ok(changed)
}
