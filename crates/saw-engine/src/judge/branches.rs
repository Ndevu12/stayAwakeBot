//! Adds to a judgement what the files of each branch of its repository gave.

use saw_model::documents::scan::JudgedBranches;
use saw_model::finding::Finding;
use saw_model::judgement::{Gap, GapKind};

use super::{Judgement, most_severe_first};

/// The most branches a note or a line on a file that could not be read names.
const MOST_BRANCHES_NAMED: usize = 5;

/// Name the first branches of a list, and how many more there are.
pub fn first_of(branches: &[String]) -> String {
    let more = branches.len().saturating_sub(MOST_BRANCHES_NAMED);
    let named = branches.iter().take(MOST_BRANCHES_NAMED).cloned();
    named.chain((more > 0).then(|| format!("and {more} more"))).collect::<Vec<_>>().join(", ")
}

/// Where git keeps what no branch holds. A finding of the checkout there names no branch.
const GIT_FOLDER: &str = ".git/";

impl Judgement {
    /// Give every finding, the advisories, the informational ones, the weaknesses and those the allowlist accepts.
    pub fn every_finding(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().chain(&self.advisories).chain(&self.informational).chain(&self.weaknesses).chain(self.accepted.iter().map(|accepted| &accepted.finding))
    }

    /// Add the findings of the branches' own judgements, and name on each finding the branches that have it.
    pub fn add_branches(&mut self, found: Vec<Judgement>, that_have: impl Fn(&Finding) -> Vec<String>) {
        let accepted = self.accepted.iter_mut().map(|accepted| &mut accepted.finding);
        for finding in self.findings.iter_mut().chain(&mut self.advisories).chain(&mut self.informational).chain(&mut self.weaknesses).chain(accepted) {
            if finding.refs.is_empty() && !finding.path.as_replaced_str().starts_with(GIT_FOLDER) {
                finding.refs = that_have(finding);
            }
        }
        for mut judged in found {
            let accepted = judged.accepted.iter_mut().map(|accepted| &mut accepted.finding);
            for finding in judged.findings.iter_mut().chain(&mut judged.advisories).chain(&mut judged.informational).chain(&mut judged.weaknesses).chain(accepted) {
                finding.refs = that_have(finding);
            }
            self.findings.extend(judged.findings);
            self.advisories.extend(judged.advisories);
            self.informational.extend(judged.informational);
            self.weaknesses.extend(judged.weaknesses);
            self.accepted.extend(judged.accepted);
            for note in judged.notes {
                if !self.notes.contains(&note) {
                    self.notes.push(note);
                }
            }
        }
        self.findings.sort_by(most_severe_first);
        self.advisories.sort_by(most_severe_first);
        self.accepted.sort_by(|first, second| most_severe_first(&first.finding, &second.finding));
    }

    /// Tell whether a line on something that could not be read is already told.
    pub fn tells_of(&self, unread: &str) -> bool {
        self.read_errors.iter().any(|told| told == unread)
    }

    /// Record which branches were judged and which could not be read. One that could not leaves a gap.
    pub fn keep_branches(&mut self, branches: JudgedBranches) {
        if !branches.unread.is_empty() {
            let detail = format!("{} branch(es) could not be read: {}", branches.unread.len(), branches.unread.join(", "));
            self.coverage.gaps.push(Gap { kind: GapKind::Unreadable, detail });
        }
        let missing = if branches.unread.is_empty() { String::new() } else { format!(" These could not be judged: {}.", first_of(&branches.unread)) };
        self.notes.push(format!("This covers the files of {} branch(es) this clone holds too.{missing} `git fetch` gets any newer ones.", branches.judged.len()).into());
        self.branches = Some(branches);
    }
}
