//! Asks one repository's history when things went in, each question once, within a budget of
//! files and time.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

use saw_model::finding::WentIn;
use saw_platform::programs::Finished;
use saw_platform::programs::git::{Context, LOCAL_TIMEOUT, Request};

use crate::examiner::local::GitAccess;

use super::shapes::is_object_id;

const FILES_AT_MOST: usize = 200;
const SECONDS_AT_MOST: u64 = 120;
const HISTORY_AS_STORED: [&str; 2] = ["-c", "core.commitGraph=false"];

/// What a question is about: one file or commit, or a set of files.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Subject {
    One(String),
    Many(Vec<String>),
}

/// One question asked of the history.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Question {
    Commit(String),
    Added(String, String, Option<u64>),
    Files(Vec<String>),
}

/// One repository's history, and what went undated and why.
pub(super) struct History<'a> {
    pub(super) access: GitAccess<'a>,
    pub(super) repo: &'a Path,
    answers: HashMap<Question, Option<WentIn>>,
    subjects: HashSet<Subject>,
    pub(super) committed: HashMap<String, bool>,
    pub(super) heads: HashMap<String, (String, u64)>,
    deadline: Instant,
    kind: Option<(String, String)>,
    pub(super) unasked: usize,
    pub(super) unanswered: usize,
    pub(super) not_asked: usize,
    pub(super) uncommitted: BTreeSet<String>,
}

impl<'a> History<'a> {
    /// Start asking a repository's history. Takes the git to ask and the repository. Returns it.
    pub(super) fn new(access: GitAccess<'a>, repo: &'a Path) -> History<'a> {
        History {
            access,
            repo,
            answers: HashMap::new(),
            subjects: HashSet::new(),
            committed: HashMap::new(),
            heads: HashMap::new(),
            deadline: Instant::now() + Duration::from_secs(SECONDS_AT_MOST),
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
            let said = self.git(&["rev-parse", "--is-shallow-repository", "--is-bare-repository"], &[], None).unwrap_or_default();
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

    /// Run a git command within the time left. Takes the arguments, which end with `--` when paths
    /// follow, the paths, and the text fed to it. Returns its output, or None.
    pub(super) fn git(&mut self, args: &[&str], paths: &[&str], fed: Option<&str>) -> Option<String> {
        self.git_bytes(args, paths, fed.map(|text| text.as_bytes().to_vec())).map(|output| String::from_utf8_lossy(&output).into_owned())
    }

    /// Run a git command within the time left and read its raw output. Takes the arguments, the
    /// paths, and the bytes fed to it. Returns its output, or None.
    pub(super) fn git_bytes(&mut self, args: &[&str], paths: &[&str], fed: Option<Vec<u8>>) -> Option<Vec<u8>> {
        let left = self.deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())?;
        let all: Vec<&str> = HISTORY_AS_STORED.iter().copied().chain(args.iter().copied()).collect();
        let mut request = Request::new(Context::Untrusted, Some(self.repo), &all);
        request.paths = paths.iter().map(|path| path.as_bytes().to_vec()).collect();
        request.stdin = Some(fed.unwrap_or_default());
        request.timeout = LOCAL_TIMEOUT.min(Duration::from_secs(left.as_secs().max(1)));
        let finished = match self.access.pass {
            Some(pass) => self.access.git.run_in(pass, &request),
            None => self.access.git.run(&request),
        };
        finished.ok().filter(Finished::succeeded).map(|done| done.stdout)
    }

    /// Read one blob's bytes. Takes its id and the size git gave for it. Returns the bytes, or None.
    pub(super) fn blob(&mut self, blob: &str, size: u64) -> Option<Vec<u8>> {
        if !is_object_id(blob) {
            return None;
        }
        let output = self.git_bytes(&["cat-file", "--batch"], &[], Some(format!("{blob}\n").into_bytes())).unwrap_or_default();
        let end = output.iter().position(|byte| *byte == b'\n').unwrap_or(output.len());
        if output[..end] != *format!("{blob} blob {size}").as_bytes() {
            return None;
        }
        let rest = output.get(end + 1..).unwrap_or_default();
        Some(rest[..rest.len().min(usize::try_from(size).unwrap_or(usize::MAX))].to_vec())
    }
}
