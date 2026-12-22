//! Reads the history kept by stash entries and by each checkout's own refs, which a walk of the
//! refs does not reach.

use std::collections::HashSet;

use saw_utils::program_text::{split_lines, stripped, words};

use crate::history_tips::history_tips;
use crate::calls::{CAT_FILE_BATCH_CHECK, REV_LIST_TREES_OF};
use crate::own_view::OwnView;

/// What the tips no ref names hold: the trees of their commits' history, and the tips that are not
/// commits, to be peeled with the refs.
#[derive(Debug, Default)]
pub struct Beyond {
    pub trees: Vec<String>,
    pub others: Vec<String>,
}

/// List the tips no ref names, stash entries and each checkout's own refs, by what they peel to.
/// Takes the view. Returns their commits, the tips that are not commits, and whether every tip was
/// listed and typed.
pub(crate) fn commits_beyond_the_refs(view: &OwnView) -> (Vec<String>, Vec<String>, bool) {
    let (tips, unlisted) = history_tips(view);
    let mut met = HashSet::new();
    let shas: Vec<&str> = tips.iter().filter(|(name, _)| !name.starts_with("refs/")).map(|(_, sha)| sha.as_str()).filter(|sha| met.insert(*sha)).collect();
    if shas.is_empty() {
        return (Vec::new(), Vec::new(), unlisted.is_empty());
    }
    let asked: String = shas.iter().map(|sha| format!("{sha}^{{}}\n")).collect();
    let Some(kinds) = view.fed(CAT_FILE_BATCH_CHECK.call(), asked.into_bytes()) else { return (Vec::new(), Vec::new(), false) };
    let text = String::from_utf8_lossy(&kinds);
    let rows: Vec<Vec<&str>> = split_lines(&text).into_iter().map(words).collect();
    let commits = rows.iter().filter(|row| row.len() == 3 && row[1] == "commit").map(|row| row[0].to_string()).collect();
    let others = rows.iter().filter(|row| row.len() == 3 && row[1] != "commit").map(|row| row[0].to_string()).collect();
    (commits, others, unlisted.is_empty() && rows.len() == shas.len())
}

/// Read the trees of the history the tips no ref names keep. Takes the view. Returns those trees
/// and the tips that are not commits, and whether every tip was listed and walked.
pub fn tips_beyond_the_refs(view: &OwnView) -> (Beyond, bool) {
    let (commits, others, listed) = commits_beyond_the_refs(view);
    let walked = if commits.is_empty() {
        Some(Vec::new())
    } else {
        let asked: String = commits.iter().map(|sha| format!("{sha}\n")).collect();
        view.fed(REV_LIST_TREES_OF.call(), asked.into_bytes())
    };
    let Some(walked) = walked else { return (Beyond { trees: Vec::new(), others }, false) };
    let text = String::from_utf8_lossy(&walked);
    let trees = split_lines(&text).into_iter().filter(|line| !stripped(line).is_empty() && !line.starts_with("commit ")).map(|line| stripped(line).to_string()).collect();
    (Beyond { trees, others }, listed)
}
