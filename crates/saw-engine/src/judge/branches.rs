//! Adds to a judgement what the files of each branch of its repository gave.

use saw_model::documents::scan::JudgedBranches;
use saw_model::finding::Finding;
use saw_model::judgement::{Gap, GapKind};

use super::{Judgement, most_severe_first};

/// Where git keeps what no branch holds.
const GIT_FOLDER: &str = ".git/";

impl Judgement {
    /// Give every finding, the advisories, the informational ones and those the allowlist accepts included.
    pub fn every_finding(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().chain(&self.advisories).chain(&self.informational).chain(self.accepted.iter().map(|accepted| &accepted.finding))
    }

    /// Add the findings of the branches' own judgements, and name on each finding the branches that have it.
    pub fn add_branches(&mut self, found: Vec<Judgement>, that_have: impl Fn(&Finding) -> Vec<String>) {
        for judged in found {
            self.findings.extend(judged.findings);
            self.advisories.extend(judged.advisories);
            self.informational.extend(judged.informational);
            self.accepted.extend(judged.accepted);
            for note in judged.notes {
                if !self.notes.contains(&note) {
                    self.notes.push(note);
                }
            }
        }
        let accepted = self.accepted.iter_mut().map(|accepted| &mut accepted.finding);
        for finding in self.findings.iter_mut().chain(&mut self.advisories).chain(&mut self.informational).chain(accepted) {
            if finding.refs.is_empty() && !finding.path.as_replaced_str().starts_with(GIT_FOLDER) {
                finding.refs = that_have(finding);
            }
        }
        self.findings.sort_by(most_severe_first);
        self.advisories.sort_by(most_severe_first);
        self.accepted.sort_by(|first, second| most_severe_first(&first.finding, &second.finding));
    }

    /// Record which branches were judged and which could not be read. One that could not leaves a gap.
    pub fn keep_branches(&mut self, branches: JudgedBranches) {
        if !branches.unread.is_empty() {
            let detail = format!("{} branch(es) could not be read: {}", branches.unread.len(), branches.unread.join(", "));
            self.coverage.gaps.push(Gap { kind: GapKind::Unreadable, detail });
        }
        self.notes.push(format!("This covers the files of the {} branch(es) this clone holds too. `git fetch` gets any newer ones.", branches.judged.len()).into());
        self.branches = Some(branches);
    }
}
