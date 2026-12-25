//! Asks one repository's history when things went in: when a commit was made, which commits added
//! a text, when a line or files last changed, and what HEAD stores, each within the time left.

use std::path::Path;
use std::time::{Duration, Instant};

use saw_platform::programs::Finished;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::calls::{
    STORED_COMMIT_DATE, STORED_COMMITS_CHANGING, STORED_LAST_CHANGE, STORED_LINE_WRITTEN, STORED_OBJECT_SIZES, STORED_OBJECTS, STORED_REPOSITORY_KIND,
};
use crate::{Call, Git, LOCAL_TIMEOUT, Pass, Request};

/// The git a dating asks, the repository it asks about, and when its time runs out.
pub struct WentInQuestions<'a> {
    git: &'a Git,
    pass: Option<&'a Pass>,
    repo: &'a Path,
    revision: &'a str,
    deadline: Instant,
}

impl<'a> WentInQuestions<'a> {
    /// Start asking. Takes the git, the pass or none, the repository and when the time runs out.
    /// Returns the questions.
    pub fn new(git: &'a Git, pass: Option<&'a Pass>, repo: &'a Path, deadline: Instant) -> WentInQuestions<'a> {
        WentInQuestions { git, pass, repo, revision: "HEAD", deadline }
    }

    /// Ask about the history a revision reaches in place of HEAD's.
    pub fn at_revision(self, revision: &'a str) -> WentInQuestions<'a> {
        WentInQuestions { revision, ..self }
    }

    /// Ask whether the history is cut short and whether the repository is bare. Returns git's
    /// answer, or None.
    pub fn repository_kind(&self) -> Option<String> {
        self.git(STORED_REPOSITORY_KIND.call(), &[], None)
    }

    /// Ask when a commit was made. Takes its full id. Returns its id and date, or None.
    pub fn commit(&self, commit: &str) -> Option<String> {
        self.git(STORED_COMMIT_DATE.with(&[commit]), &[], None)
    }

    /// Ask which first-parent commits changed how often a text occurs in a file, newest first. Takes
    /// the path, the text and the most commits to name.
    pub fn commits_changing(&self, path: &SurrogateText, text: &str, candidates_at_most: usize) -> Option<String> {
        self.git(STORED_COMMITS_CHANGING.with(&[&candidates_at_most.to_string(), text, self.revision]), &named(std::slice::from_ref(path))?, None)
    }

    /// Ask the id, type and size of objects. Takes one object name per line. Returns a line per
    /// object, or None.
    pub fn object_sizes(&self, fed: &str) -> Option<String> {
        self.git(STORED_OBJECT_SIZES.call(), &[], Some(fed))
    }

    /// Ask the id and date of the last commit that wrote one line of a file, the line counted from 1.
    pub fn line_last_written(&self, line: u64, path: &SurrogateText) -> Option<String> {
        let mut range = format!("{line},{line}:").into_bytes();
        range.extend_from_slice(&encoded(path)?);
        self.git(STORED_LINE_WRITTEN.with_bytes(&[&range, self.revision.as_bytes()]), &[], None)
    }

    /// Ask the id and date of the last commit that changed any of the files.
    pub fn files_last_changed(&self, paths: &[SurrogateText]) -> Option<String> {
        self.git(STORED_LAST_CHANGE.with(&[self.revision]), &named(paths)?, None)
    }

    /// Read one blob's bytes. Takes its id and the size git gave for it. Returns the bytes, or None.
    pub fn blob(&self, blob: &str, size: u64) -> Option<Vec<u8>> {
        let output = self.git_bytes(STORED_OBJECTS.call(), &[], Some(format!("{blob}\n").into_bytes())).unwrap_or_default();
        let end = output.iter().position(|byte| *byte == b'\n').unwrap_or(output.len());
        if output[..end] != *format!("{blob} blob {size}").as_bytes() {
            return None;
        }
        let rest = output.get(end + 1..).unwrap_or_default();
        Some(rest[..rest.len().min(usize::try_from(size).unwrap_or(usize::MAX))].to_vec())
    }

    fn git(&self, call: Call, paths: &[Vec<u8>], fed: Option<&str>) -> Option<String> {
        self.git_bytes(call, paths, fed.map(|text| text.as_bytes().to_vec())).map(|output| String::from_utf8_lossy(&output).into_owned())
    }

    fn git_bytes(&self, call: Call, paths: &[Vec<u8>], fed: Option<Vec<u8>>) -> Option<Vec<u8>> {
        let left = self.deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())?;
        let mut request = Request::new(Some(self.repo), call);
        request.paths = paths.to_vec();
        request.stdin = Some(fed.unwrap_or_default());
        request.timeout = LOCAL_TIMEOUT.min(Duration::from_secs(left.as_secs().max(1)));
        let finished = match self.pass {
            Some(pass) => self.git.run_in(pass, &request),
            None => self.git.run(&request),
        };
        finished.ok().filter(Finished::succeeded).map(|done| done.stdout)
    }
}

/// Encode paths to the bytes git stores for them, None when one holds a lone surrogate no byte stands for.
fn named(paths: &[SurrogateText]) -> Option<Vec<Vec<u8>>> {
    paths.iter().map(encoded).collect()
}
