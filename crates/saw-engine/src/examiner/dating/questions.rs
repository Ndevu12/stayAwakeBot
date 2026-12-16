//! The questions a dating asks: when a commit was made, when a text was added to a file, and when
//! files last changed.

use saw_model::finding::WentIn;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::history::{History, Question, Subject};
use super::shapes::{find, is_object_id, is_plain, is_searchable, parsed, starts_on_line};

const COMMIT: &str = "commit";
const ADDED: &str = "added";
const LINE: &str = "line";
const FILES: &str = "files";
const CANDIDATES_AT_MOST: usize = 50;
pub(super) const READ_AT_MOST: u64 = 64 << 20;

impl History<'_> {
    /// Date a commit. Takes its full id. Returns its date, or None.
    pub(super) fn of_commit(&mut self, commit: &str) -> Option<WentIn> {
        if !is_object_id(commit) {
            self.not_asked += 1;
            return None;
        }
        self.ask(Subject::One(commit.into()), Question::Commit(commit.to_string()))
    }

    /// Date the commit that added a text to a file, the last commit that wrote its line, or the
    /// file's last change. Takes the path, the text and its 1-based line. Returns the date found,
    /// or None.
    pub(super) fn of_text(&mut self, path: &SurrogateText, text: &str, line: Option<u64>) -> Option<WentIn> {
        if !is_plain(path) {
            self.not_asked += 1;
            return None;
        }
        if !is_searchable(text) {
            return self.of_files(std::slice::from_ref(path));
        }
        self.ask(Subject::One(path.clone()), Question::Added(path.clone(), text.to_string(), line))
    }

    /// Date the last commit that changed any of the files. Takes the paths. Returns the date found,
    /// or None.
    pub(super) fn of_files(&mut self, paths: &[SurrogateText]) -> Option<WentIn> {
        let named: Vec<SurrogateText> = paths.iter().cloned().collect::<std::collections::BTreeSet<_>>().into_iter().collect();
        if named.is_empty() || !named.iter().all(is_plain) {
            self.not_asked += 1;
            return None;
        }
        self.ask(Subject::Many(named.clone()), Question::Files(named))
    }

    /// Ask git a question. Takes the question. Returns git's answer, or None.
    pub(super) fn answer(&mut self, question: &Question) -> Option<WentIn> {
        match question {
            Question::Commit(commit) => {
                let said = self.asked.commit(commit);
                parsed(said.as_deref(), COMMIT)
            }
            Question::Added(path, text, line) => self.added(path, text, *line),
            Question::Files(paths) => self.files(paths),
        }
    }

    fn added(&mut self, path: &SurrogateText, text: &str, line: Option<u64>) -> Option<WentIn> {
        let one = std::slice::from_ref(path);
        if !self.is_committed(one) {
            return None;
        }
        let wanted = text.as_bytes();
        let Some(content) = self.committed_bytes(path).filter(|content| find(content, wanted, 0).is_some()) else {
            return self.files(one);
        };
        let said = self.asked.commits_changing(path, text, CANDIDATES_AT_MOST);
        let candidates: Vec<Option<WentIn>> = said.as_deref().unwrap_or_default().lines().map(|row| parsed(Some(row), ADDED)).collect();
        if said.as_deref().is_some_and(|said| !said.is_empty()) && candidates.iter().all(Option::is_some) {
            let candidates: Vec<WentIn> = candidates.into_iter().flatten().collect();
            if let Some(added) = self.first_added(&candidates, path, wanted) {
                return Some(added);
            }
        }
        if !path.view().contains(':') && starts_on_line(&content, wanted, line) {
            return self.line(path, line.unwrap_or_default());
        }
        self.files(one)
    }

    fn first_added(&mut self, candidates: &[WentIn], path: &SurrogateText, wanted: &[u8]) -> Option<WentIn> {
        let in_tree = self.in_tree(path);
        let fed: String = candidates.iter().map(|candidate| format!("{}^:{in_tree}\n", candidate.commit)).collect();
        let sizes = self.asked.object_sizes(&fed)?;
        let rows: Vec<String> = sizes.lines().map(str::to_string).collect();
        if rows.len() != candidates.len() {
            return None;
        }
        for (candidate, row) in candidates.iter().zip(rows) {
            let parts: Vec<&str> = row.split(' ').collect();
            if parts.last() == Some(&"missing") {
                return Some(candidate.clone());
            }
            if parts.len() != 3 || parts[1] != "blob" || parts[2].is_empty() || !parts[2].bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let size: u64 = parts[2].parse().ok()?;
            if size > READ_AT_MOST {
                return None;
            }
            let body = self.blob(parts[0], size)?;
            if find(&body, wanted, 0).is_none() {
                return Some(candidate.clone());
            }
        }
        None
    }

    fn line(&mut self, path: &SurrogateText, line: u64) -> Option<WentIn> {
        let one = std::slice::from_ref(path);
        if !self.is_committed(one) {
            return None;
        }
        match self.asked.line_last_written(line, path) {
            Some(said) => parsed(Some(&said), LINE),
            None => self.files(one),
        }
    }

    fn files(&mut self, paths: &[SurrogateText]) -> Option<WentIn> {
        if !self.is_committed(paths) {
            return None;
        }
        let said = self.asked.files_last_changed(paths);
        parsed(said.as_deref(), FILES)
    }
}
