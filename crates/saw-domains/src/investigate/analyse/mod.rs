//! Analyses an evidence folder offline into the `Investigation` document: every stored blob judged
//! by the one engine, then the rules of state, spread, entry, risk and indicators.

pub mod at_risk;
mod bare_repository;
pub mod carrying;
mod commit_record;
mod evidence;
pub mod events;
pub mod git_facts;
pub mod indicators;
pub mod push_log;
pub mod repository;
pub mod spread;
pub mod states;
pub mod stored;

use std::collections::BTreeMap;
use std::path::Path;

use saw_engine::policy::Policy;
use saw_engine::scan::{LocalRun, ScanSession};
use saw_git::evidence_repository::{EvidenceRepository, open_bundle};
use saw_model::documents::investigation::Investigation;

use evidence::CollectedRepository;
use git_facts::NoRepository;
use repository::{Collected, Investigated, investigated};
use states::state_rank;
use stored::StoredBlobs;

/// When an investigation was made and by which saw.
pub struct Made<'a> {
    pub generated_at: &'a str,
    pub saw_version: &'a str,
}

/// Analyse a verified evidence folder with the policy's payload signatures, or say which file stopped it.
pub fn analyse(evidence: &Path, session: &ScanSession, policy: &Policy, made: Made<'_>) -> Result<Investigation, String> {
    let payload = policy.payload_signatures();
    let run = LocalRun { signatures: &payload, ..session.local_run(policy, false) };
    let accounts = evidence::accounts(evidence)?;
    let mut investigated_ones = Vec::new();
    for folder in &evidence::account_folders(evidence)? {
        for collected in evidence::repositories(evidence, folder)? {
            investigated_ones.push(repository_investigated(&run, collected)?);
        }
    }
    investigated_ones.sort_by(|one, other| {
        let key = |done: &Investigated| (state_rank(done.repository.state), done.repository.account.clone(), done.repository.name.clone());
        key(one).cmp(&key(other))
    });
    let mut sha256_of = BTreeMap::new();
    let mut weak_workflows = BTreeMap::new();
    let mut repositories = Vec::new();
    for done in investigated_ones {
        sha256_of.extend(done.sha256_of);
        if !done.weak_workflows.is_empty() {
            weak_workflows.insert(spread::full_name(&done.repository), done.weak_workflows);
        }
        repositories.push(done.repository);
    }
    Ok(Investigation {
        generated_at: made.generated_at.to_string(),
        saw_version: made.saw_version.to_string(),
        accounts,
        bursts: spread::bursts(&repositories),
        entry: spread::entry(&repositories),
        at_risk: at_risk::at_risk(&repositories, &weak_workflows),
        indicators: indicators::indicators(&repositories, &sha256_of),
        repositories,
    })
}

/// Open one repository's bundle, judge every blob it stores and investigate it.
fn repository_investigated(run: &LocalRun<'_>, collected: CollectedRepository) -> Result<Investigated, String> {
    let named = Collected { account: &collected.account, name: &collected.name, log: &collected.log, unretrievable: collected.unretrievable.clone() };
    let Some(bundle) = &collected.bundle else { return Ok(investigated(named, &NoRepository, &StoredBlobs::default())) };
    let store = run.scratch.new_dir("an evidence repository", None).map_err(|error| format!("{}: no folder to open it in: {error}", bundle.display()))?;
    let repo = store.join("repo.git");
    open_bundle(run.git, &repo, bundle)?;
    let stored = StoredBlobs::of(&run.stored_judgement(&repo));
    let facts = EvidenceRepository::new(run.git, &repo);
    let done = investigated(named, &facts, &stored);
    match facts.faults().first() {
        Some(fault) => Err(format!("{}: {fault}", bundle.display())),
        None => Ok(done),
    }
}
