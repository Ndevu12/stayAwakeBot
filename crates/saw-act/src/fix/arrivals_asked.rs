//! What earlier runs kept for a repository, and this run's asking with it: an earlier decision answers its file, the operator answers the rest, and the answers are kept.

use std::collections::BTreeSet;

use saw_git::history::GitRepo;
use saw_model::fix_report::questions::DeliveryQuestion;
use saw_platform::env::Environment;

use super::arrival_decisions::{DECIDED_NAME, Decision, KEEP_DECISION, TAKE_OUT_DECISION, add_decisions, read_decisions};
use super::arrival_questions::{ASKED_PER_RUN, AddedBy, Asking, FileVersion, decisions, settle, standing, still_to_ask, with_mentions, without};
use super::arrival_record::{Record, keep_only, read_all};
use super::arrivals_for_fix::ArrivalAnswers;
use super::record_files::state_dir;

/// Where this run asks: the repository's objects, the operator if anyone can be asked, and where answers are kept.
pub struct Asked<'a, 'r> {
    pub objects: &'a GitRepo<'a>,
    pub resolver: Option<Asking<'r>>,
    pub environment: &'a Environment,
    pub slug: &'a str,
}

/// The decisions and records earlier runs kept for one repository, and the stores that could not be read.
#[derive(Default)]
pub struct KeptAnswers {
    pub decided: Vec<Decision>,
    pub records: Vec<Record>,
    pub unreadable: Vec<String>,
}

impl KeptAnswers {
    /// Read what earlier runs kept for a repository's slug, nothing for a repository without one.
    pub fn read(environment: &Environment, slug: &str) -> KeptAnswers {
        if slug.is_empty() {
            return KeptAnswers::default();
        }
        let (decided, read) = read_decisions(environment, slug);
        let (records, unreadable) = read_all(environment, slug);
        let mut unreadable: Vec<String> = unreadable.iter().map(|path| path.display().to_string()).collect();
        if !read {
            unreadable.push(state_dir(environment, slug).join(DECIDED_NAME).display().to_string());
        }
        KeptAnswers { decided, records, unreadable }
    }

    /// List every delivery the records hold.
    pub fn recorded(&self) -> Vec<DeliveryQuestion> {
        self.records.iter().flat_map(|record| record.deliveries.iter().cloned()).collect()
    }

    /// Answer the questions from earlier decisions, put the rest to the operator and keep the answers, giving the questions still undecided.
    pub fn ask(&self, asked: &Asked<'_, '_>, every: Vec<DeliveryQuestion>, added_by: &AddedBy, answers: &mut ArrivalAnswers) -> Vec<DeliveryQuestion> {
        let earlier = standing(&self.decided, added_by);
        let keeps: BTreeSet<FileVersion> = earlier.iter().filter(|(_, decision)| decision.decision == KEEP_DECISION).map(|(version, _)| version.clone()).collect();
        let undecided = without(every, &earlier);
        for (version, _) in earlier.iter().filter(|(_, decision)| decision.decision == TAKE_OUT_DECISION) {
            answers.taken.push((version.0.clone(), version.1.clone(), added_by.get(version).into_iter().flatten().cloned().collect()));
        }
        let Some(resolver) = asked.resolver.filter(|_| !undecided.is_empty()) else { return undecided };
        let mut put = with_mentions(asked.objects, &undecided[..undecided.len().min(ASKED_PER_RUN)]);
        put.extend_from_slice(&undecided[put.len()..]);
        let settled = settle(&put, resolver, added_by);
        let answered = decisions(&settled);
        let saved = answered.is_empty() || (!asked.slug.is_empty() && add_decisions(asked.environment, asked.slug, &answered));
        answers.not_saved = !saved;
        if saved && !answered.is_empty() {
            let mut now = keeps;
            now.extend(answered.iter().filter(|decision| decision.decision == KEEP_DECISION).map(|decision| (decision.path.clone(), decision.blob.clone())));
            for record in &self.records {
                keep_only(record, &still_to_ask(&record.deliveries, &now, &|_, _, _| true));
            }
        }
        answers.taken.extend(settled.take_out.iter().map(|file| (file.path.clone(), file.blob.clone(), settled.delivered_in.get(&(file.path.clone(), file.blob.clone())).cloned().unwrap_or_default())));
        settled.undecided
    }
}
