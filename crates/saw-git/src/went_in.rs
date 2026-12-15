//! Asks one repository's history when things went in: when a commit was made, which commits added
//! a text, when a line or files last changed, and what HEAD stores, each within the time left.

use std::path::Path;
use std::time::{Duration, Instant};

use saw_platform::programs::Finished;
use saw_utils::encodings::surrogate_escape::encoded;
use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::{Context, FollowedLine, Git, LOCAL_TIMEOUT, Pass, Request};

const HISTORY_AS_STORED: [&str; 2] = ["-c", "core.commitGraph=false"];
const FORMAT: &str = "--format=%H %cs";
const OBJECT_SIZES: &str = "--batch-check=%(objectname) %(objecttype) %(objectsize)";

/// The git a dating asks, the repository it asks about, and when its time runs out.
pub struct WentInQuestions<'a> {
    git: &'a Git,
    pass: Option<&'a Pass>,
    repo: &'a Path,
    deadline: Instant,
}

impl<'a> WentInQuestions<'a> {
    /// Start asking. Takes the git, the pass or none, the repository and when the time runs out.
    /// Returns the questions.
    pub fn new(git: &'a Git, pass: Option<&'a Pass>, repo: &'a Path, deadline: Instant) -> WentInQuestions<'a> {
        WentInQuestions { git, pass, repo, deadline }
    }

    /// Ask whether the history is cut short and whether the repository is bare. Returns git's
    /// answer, or None.
    pub fn repository_kind(&self) -> Option<String> {
        self.git(&["rev-parse", "--is-shallow-repository", "--is-bare-repository"], &[], None)
    }

    /// Ask when a commit was made. Takes its full id. Returns its id and date, or None.
    pub fn commit(&self, commit: &str) -> Option<String> {
        self.git(&["show", "-s", FORMAT, commit, "--"], &[], None)
    }

    /// Ask which first-parent commits changed how often a text occurs in a file. Takes the path as
    /// main holds it, the text and the most commits to name. Returns each commit's id and date, newest
    /// first, or None.
    pub fn commits_changing(&self, path: &SurrogateText, text: &str, candidates_at_most: usize) -> Option<String> {
        let candidates_at_most = format!("-n{candidates_at_most}");
        let pickaxe = format!("-S{text}");
        self.git(&["log", "--diff-merges=first-parent", "-s", &candidates_at_most, &pickaxe, FORMAT, "HEAD", "--"], &named(std::slice::from_ref(path))?, None)
    }

    /// Ask the id, type and size of objects. Takes one object name per line. Returns a line per
    /// object, or None.
    pub fn object_sizes(&self, fed: &str) -> Option<String> {
        self.git(&["cat-file", OBJECT_SIZES], &[], Some(fed))
    }

    /// Ask the last commit that wrote one line of a file. Takes the 1-based line and the path as main
    /// holds it. Returns its id and date, or None.
    pub fn line_last_written(&self, line: u64, path: &SurrogateText) -> Option<String> {
        let path = encoded(path)?;
        let followed = FollowedLine { line, path: &path };
        self.git_following(&["log", "-1", "-s", FORMAT, "HEAD", "--"], Some(followed))
    }

    /// Ask the last commit that changed any of the files. Takes the paths as main holds them.
    /// Returns its id and date, or None.
    pub fn files_last_changed(&self, paths: &[SurrogateText]) -> Option<String> {
        self.git(&["log", "-1", FORMAT, "HEAD", "--"], &named(paths)?, None)
    }

    /// Read one blob's bytes. Takes its id and the size git gave for it. Returns the bytes, or None.
    pub fn blob(&self, blob: &str, size: u64) -> Option<Vec<u8>> {
        let output = self.git_bytes(&["cat-file", "--batch"], &[], Some(format!("{blob}\n").into_bytes()), None).unwrap_or_default();
        let end = output.iter().position(|byte| *byte == b'\n').unwrap_or(output.len());
        if output[..end] != *format!("{blob} blob {size}").as_bytes() {
            return None;
        }
        let rest = output.get(end + 1..).unwrap_or_default();
        Some(rest[..rest.len().min(usize::try_from(size).unwrap_or(usize::MAX))].to_vec())
    }

    fn git(&self, args: &[&str], paths: &[Vec<u8>], fed: Option<&str>) -> Option<String> {
        self.git_bytes(args, paths, fed.map(|text| text.as_bytes().to_vec()), None).map(|output| String::from_utf8_lossy(&output).into_owned())
    }

    fn git_following(&self, args: &[&str], followed: Option<FollowedLine>) -> Option<String> {
        self.git_bytes(args, &[], None, followed).map(|output| String::from_utf8_lossy(&output).into_owned())
    }

    fn git_bytes(&self, args: &[&str], paths: &[Vec<u8>], fed: Option<Vec<u8>>, followed: Option<FollowedLine>) -> Option<Vec<u8>> {
        let left = self.deadline.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())?;
        let all: Vec<&str> = HISTORY_AS_STORED.iter().copied().chain(args.iter().copied()).collect();
        let mut request = Request::new(Context::Untrusted, Some(self.repo), &all);
        request.paths = paths.to_vec();
        request.followed_line = followed;
        request.stdin = Some(fed.unwrap_or_default());
        request.timeout = LOCAL_TIMEOUT.min(Duration::from_secs(left.as_secs().max(1)));
        let finished = match self.pass {
            Some(pass) => self.git.run_in(pass, &request),
            None => self.git.run(&request),
        };
        finished.ok().filter(Finished::succeeded).map(|done| done.stdout)
    }
}

/// Encode paths to the bytes git stores for them. Takes the paths main holds. Returns their
/// bytes, or None when one holds a lone surrogate no byte stands for.
fn named(paths: &[SurrogateText]) -> Option<Vec<Vec<u8>>> {
    paths.iter().map(encoded).collect()
}
