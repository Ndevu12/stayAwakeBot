//! Holds a repository to what a complete reading of its copy proves: a partly read copy keeps the
//! harm it proves and names no pusher, and one that proves none is not checked.

use saw_model::documents::investigation::{RepositoryInvestigation, UnknownArrival, UnknownArrivalReason};

use super::events::effect_of;
use super::git_facts::GitFacts;
use super::repository::{Collected, Investigated, investigated};
use super::spread::utc_microseconds;
use super::states::{proven_harm, unread_versions_gap};
use super::stored::StoredBlobs;

/// Why no push is placed or blamed in a repository whose copy could not be fully read.
pub const COPY_PARTLY_READ: &str = "its repository's copy could not be fully read";

/// Investigate one repository, or say why it could not be checked when a question its facts could
/// not answer leaves no harm proven. Proven harm beside unread stored versions names no pusher.
pub fn checked_repository(collected: Collected<'_>, facts: &dyn GitFacts, stored: &StoredBlobs) -> Result<Investigated, String> {
    let mut done = investigated(collected, facts, stored);
    let harm = proven_harm(done.repository.state);
    let gap = match facts.faults().into_iter().next() {
        Some(fault) if !harm => return Err(format!("its copy could not be read: {fault}")),
        Some(fault) => format!("its copy could not be fully read: {fault}"),
        None if harm && stored.unread_versions > 0 => unread_versions_gap(stored.unread_versions),
        None => return Ok(done),
    };
    done.repository.partly_read = Some(gap);
    blame_no_push(&mut done.repository);
    Ok(done)
}

/// Turn each push's first arrivals into arrivals whose push cannot be named, and keep of each push
/// only the tips its reading proves carry.
fn blame_no_push(repository: &mut RepositoryInvestigation) {
    for event in &mut repository.events {
        let by = utc_microseconds(&event.time).is_some().then(|| event.time.clone());
        for blob in std::mem::take(&mut event.first_arrival_of) {
            let reason = UnknownArrivalReason::PushPartlyRead;
            repository.unknown_arrivals.push(UnknownArrival { blob, reason, by: by.clone(), reference: event.reference.clone(), commit: event.after.clone(), place: None });
        }
        event.new_payload = false;
        event.first_carrying_commit = None;
        event.before_tip_carries = event.before_tip_carries.filter(|carries| *carries);
        event.after_tip_carries = event.after_tip_carries.filter(|carries| *carries);
        event.unknown.get_or_insert_with(|| COPY_PARTLY_READ.to_string());
        event.effect = effect_of(event);
    }
}
