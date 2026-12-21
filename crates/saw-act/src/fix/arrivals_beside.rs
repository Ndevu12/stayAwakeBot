//! The files a commit added next to a confirmed payload, left undecided for the operator.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use saw_git::Git;
use saw_git::history::GitRepo;
use saw_git::origin::origin_slug;
use saw_git::working_tree::listed_entries::git_dir;
use saw_model::finding::Finding;
use saw_model::fix_report::questions::{ArrivedFile, DeliveryQuestion};
use saw_platform::env::Environment;
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::arrival_decisions::add_decisions;
use super::arrival_questions::{ASKED_PER_RUN, Asking, FileVersion, decisions, settle, with_mentions};
use super::arrivals_for_fix::{ArrivalAnswers, confirmed_versions, settled_arrivals};
use super::held::StoredJudge;
use super::verdict::Arrivals;
use crate::remediation::delivery::{Brought, Ordered, add_first_carriers, brought_by_each, sweep_merges};

/// Where the arrivals of one fix are read and asked: git, the repository, the base's ref, the fix branch, where answers are kept and the operator, if anyone can be asked.
pub struct ArrivalsAt<'a, 'r> {
    pub git: &'a Git,
    pub repo: &'a Path,
    pub baseref: &'a str,
    pub fix_branch: &'a str,
    pub environment: &'a Environment,
    pub resolver: Option<Asking<'r>>,
}

/// Name the files each commit bringing a confirmed payload at the paths also added, put them to the operator when one can be asked, and leave the rest undecided.
pub fn arrivals_beside(at: &ArrivalsAt<'_, '_>, paths: &[SurrogateText], findings: &[Finding], stored: &dyn StoredJudge) -> Arrivals {
    let paths: BTreeSet<SurrogateText> = paths.iter().cloned().collect();
    let mut answers = ArrivalAnswers { holds_its_history: holds_its_history(at.git, at.repo), ..ArrivalAnswers::default() };
    let objects = GitRepo::new(at.repo, at.git, None);
    let mut questions = Vec::new();
    let mut added_by: BTreeMap<FileVersion, BTreeSet<String>> = BTreeMap::new();
    if !paths.is_empty() {
        let mut excluded: BTreeSet<SurrogateText> = paths.clone();
        excluded.extend(findings.iter().map(|finding| finding.path.clone()));
        let sweeps = sweep_merges(&objects, findings);
        answers.unread.extend(sweeps.failed.iter().map(|(_, detail)| detail.clone()));
        let mut deliveries = sweeps.swept.clone();
        let mut carriers: BTreeMap<SurrogateText, Vec<String>> = BTreeMap::new();
        for path in &paths {
            match confirmed_versions(&objects, path, stored) {
                Ok(commits) => {
                    carriers.insert(path.clone(), commits);
                }
                Err(missed) => answers.unread.push(missed.0),
            }
        }
        add_first_carriers(&objects, &carriers, &mut deliveries, &mut answers.unread);
        deliveries.retain(|(commit, _)| !sweeps.left_to_ask.iter().any(|(asked, _)| asked == commit));
        for (_, swept) in sweeps.swept.iter().chain(&sweeps.left_to_ask) {
            excluded.extend(swept.iter().cloned());
        }
        let commits: Vec<String> = deliveries.iter().map(|(commit, _)| commit.clone()).collect();
        let mut brought: BTreeMap<String, Option<Brought>> = BTreeMap::new();
        brought_by_each(&objects, &commits, &mut brought);
        questions = questions_from_history(&objects, &deliveries, &brought, &excluded, &mut answers, &mut added_by);
    }
    if let Some(resolver) = at.resolver.filter(|_| !questions.is_empty()) {
        let mut put = with_mentions(&objects, &questions[..questions.len().min(ASKED_PER_RUN)]);
        put.extend_from_slice(&questions[put.len()..]);
        let settled = settle(&put, resolver, &added_by);
        let answered = decisions(&settled);
        answers.not_saved = !answered.is_empty() && !origin_slug(at.git, at.repo).is_some_and(|slug| add_decisions(at.environment, &slug, &answered));
        answers.taken.extend(settled.take_out.iter().map(|file| (file.path.clone(), file.blob.clone(), settled.delivered_in.get(&(file.path.clone(), file.blob.clone())).cloned().unwrap_or_default())));
        questions = settled.undecided;
    }
    answers.undecided_files = questions.iter().flat_map(|question| question.files.iter().map(|file| file.path.clone())).collect();
    settled_arrivals(at.git, at.repo, answers, at.baseref, at.fix_branch)
}

/// Build one question per delivery from the files it added that nothing else handles, noting the first commits that added any and every delivery of each file.
fn questions_from_history(objects: &GitRepo<'_>, deliveries: &Ordered<SurrogateText>, brought: &BTreeMap<String, Option<Brought>>, excluded: &BTreeSet<SurrogateText>, answers: &mut ArrivalAnswers, added_by: &mut BTreeMap<FileVersion, BTreeSet<String>>) -> Vec<DeliveryQuestion> {
    let mut seen: BTreeSet<FileVersion> = BTreeSet::new();
    let mut questions = Vec::new();
    for (commit, removing) in deliveries {
        let Some(Some(found)) = brought.get(commit) else {
            answers.unread.push(commit.chars().take(12).collect());
            continue;
        };
        if !found.parentless {
            for (path, blob) in found.added.iter().filter(|(path, _)| !excluded.contains(path)) {
                added_by.entry((path.clone(), blob.clone())).or_default().insert(commit.clone());
            }
        }
        let fresh: Vec<FileVersion> = found.added.iter().filter(|(path, blob)| !excluded.contains(path) && !seen.contains(&(path.clone(), blob.clone()))).cloned().collect();
        if found.parentless {
            if !fresh.is_empty() {
                answers.first_commits.push(commit.chars().take(12).collect());
            }
            continue;
        }
        if fresh.is_empty() {
            continue;
        }
        seen.extend(fresh.iter().cloned());
        let summary = objects.commit_summary(commit);
        let mut removing = removing.clone();
        removing.sort();
        questions.push(DeliveryQuestion {
            commit: commit.clone(),
            date: summary.date.into(),
            subject: summary.subject.into(),
            removing,
            files: fresh.into_iter().map(|(path, blob)| ArrivedFile { path, blob }).collect(),
            changed: found.changed.iter().filter(|path| !excluded.contains(*path)).map(SurrogateText::with_surrogates_replaced).collect(),
            ..DeliveryQuestion::default()
        });
    }
    questions
}

/// Tell whether the repository holds its whole history, not a shallow part of it.
fn holds_its_history(git: &Git, repo: &Path) -> bool {
    !Path::new(&git_dir(git, repo)).join("shallow").exists()
}
