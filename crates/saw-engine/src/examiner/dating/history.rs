//! Asks one repository's history when things went in, each question once, within a budget of
//! files and time.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

use saw_git::went_in::WentInQuestions;
use saw_model::finding::WentIn;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::examiner::local::GitAccess;

use super::shapes::is_object_id;

const FILES_AT_MOST: usize = 200;
const SECONDS_AT_MOST: u64 = 120;

/// What a question is about: one file or commit, or a set of files.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Subject {
    One(SurrogateText),
    Many(Vec<SurrogateText>),
}

/// One question asked of the history.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Question {
    Commit(String),
    Added(SurrogateText, String, Option<u64>),
    Files(Vec<SurrogateText>),
}

/// One repository's history, and what went undated and why.
pub(super) struct History<'a> {
    pub(super) access: GitAccess<'a>,
    pub(super) repo: &'a Path,
    pub(super) git_folder: &'a Path,
    pub(super) revision: &'a str,
    pub(super) asked: WentInQuestions<'a>,
    answers: HashMap<Question, Option<WentIn>>,
    subjects: HashSet<Subject>,
    pub(super) committed: HashMap<SurrogateText, bool>,
    pub(super) heads: HashMap<SurrogateText, (String, u64)>,
    deadline: Instant,
    kind: Option<(String, String)>,
    pub(super) unasked: usize,
    pub(super) unanswered: usize,
    pub(super) not_asked: usize,
    pub(super) uncommitted: BTreeSet<SurrogateText>,
}

impl<'a> History<'a> {
    /// Start asking the history of the repository whose files are on disk in a folder, or of the
    /// repository and revision a copy in that folder stands for.
    pub(super) fn new(access: GitAccess<'a>, repo: &'a Path, stands_for: Option<(&'a Path, &'a str)>) -> History<'a> {
        let deadline = Instant::now() + Duration::from_secs(SECONDS_AT_MOST);
        let (git_folder, revision) = stands_for.unwrap_or((repo, "HEAD"));
        History {
            access,
            repo,
            git_folder,
            revision,
            asked: WentInQuestions::new(access.git, access.pass, git_folder, deadline).at_revision(revision),
            answers: HashMap::new(),
            subjects: HashSet::new(),
            committed: HashMap::new(),
            heads: HashMap::new(),
            deadline,
            kind: None,
            unasked: 0,
            unanswered: 0,
            not_asked: 0,
            uncommitted: BTreeSet::new(),
        }
    }

    /// Tell whether git says the repository's history is cut short. Returns the answer.
    pub(super) fn is_shallow(&mut self) -> bool {
        self.repository().0 == "true"
    }

    /// Tell whether git says the history is whole. Returns the answer, false where git cannot say.
    pub(super) fn is_whole(&mut self) -> bool {
        self.repository().0 == "false"
    }

    /// Tell whether the repository is bare. Returns the answer.
    pub(super) fn is_bare(&mut self) -> bool {
        self.repository().1 == "true"
    }

    fn repository(&mut self) -> (String, String) {
        if self.kind.is_none() {
            let said = self.asked.repository_kind().unwrap_or_default();
            let words: Vec<&str> = said.split_whitespace().collect();
            let known = words.len() == 2 && words.iter().all(|word| matches!(*word, "true" | "false"));
            self.kind = Some(if known { (words[0].to_string(), words[1].to_string()) } else { (String::new(), String::new()) });
        }
        self.kind.clone().unwrap_or_default()
    }

    /// Answer a question once, within the budget. Takes what it is about and the question. Returns
    /// the answer, None for one git did not give or the budget left unasked.
    pub(super) fn ask(&mut self, subject: Subject, question: Question) -> Option<WentIn> {
        if let Some(answer) = self.answers.get(&question) {
            return answer.clone();
        }
        let new = !self.subjects.contains(&subject);
        if (new && self.subjects.len() >= FILES_AT_MOST) || Instant::now() >= self.deadline {
            self.unasked += 1;
            return None;
        }
        self.subjects.insert(subject.clone());
        let answer = self.answer(&question);
        if answer.is_none() && self.is_answerable(&subject) {
            self.unanswered += 1;
        }
        self.answers.insert(question, answer.clone());
        answer
    }

    fn is_answerable(&mut self, subject: &Subject) -> bool {
        let paths = match subject {
            Subject::One(path) => std::slice::from_ref(path).to_vec(),
            Subject::Many(paths) => paths.clone(),
        };
        self.is_whole() && !paths.iter().any(|path| self.uncommitted.contains(path))
    }

    /// Read one blob's bytes. Takes its id and the size git gave for it. Returns the bytes, or None.
    pub(super) fn blob(&mut self, blob: &str, size: u64) -> Option<Vec<u8>> {
        if !is_object_id(blob) {
            return None;
        }
        self.asked.blob(blob, size)
    }
}
