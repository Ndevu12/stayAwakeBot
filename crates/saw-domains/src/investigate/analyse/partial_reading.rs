//! Holds a repository to what a complete reading of its copy proves: a partly read copy keeps the
//! harm it proves and names no pusher what it left out could have come before, and one that proves none
//! is not checked.

use std::collections::BTreeSet;

use saw_model::documents::investigation::{RepositoryInvestigation, UnknownArrival, UnknownArrivalReason};

use super::events::effect_of;
use super::git_facts::GitFacts;
use super::missing_commits::first_pushes_a_missing_commit_could_precede;
use super::repository::{Collected, Investigated, investigated};
use super::spread::utc_microseconds;
use super::states::proven_harm;
use super::stored::StoredBlobs;

/// Why no push is placed or blamed in a repository whose copy could not be fully read.
pub const COPY_PARTLY_READ: &str = "its repository's copy could not be fully read";

/// The pushes of a partly read repository that name no pusher.
enum Unnamed {
    /// Every push, for a part left out that the push log gives no time.
    EveryPush,
    /// The pushes, by place, that a missing commit could have come in before.
    Pushes(BTreeSet<usize>),
}

/// Investigate one repository, or say why it could not be checked when a question its facts could
/// not answer leaves no harm proven. Proven harm beside a part left out that could come first names no pusher.
pub fn checked_repository(collected: Collected<'_>, facts: &dyn GitFacts, stored: &StoredBlobs) -> Result<Investigated, String> {
    let mut done = investigated(collected, facts, stored);
    let harm = proven_harm(done.repository.state);
    let (gap, unnamed) = match facts.faults().into_iter().next() {
        Some(fault) if !harm => return Err(format!("its copy could not be read: {fault}")),
        Some(fault) => (format!("its copy could not be fully read: {fault}"), Unnamed::EveryPush),
        None if harm && !done.reading_gaps.is_empty() => {
            let unnamed = if stored.unread_versions > 0 { Unnamed::EveryPush } else { Unnamed::Pushes(first_pushes_a_missing_commit_could_precede(&done.missing_commits, &done.repository.events)) };
            (done.reading_gaps.join("; "), unnamed)
        }
        None => return Ok(done),
    };
    done.repository.partly_read = Some(gap);
    blame_no_push(&mut done.repository, &unnamed);
    Ok(done)
}

/// Turn the first arrivals of each unnamed push into arrivals whose push cannot be named, and keep of
/// it only the tips its reading proves carry.
fn blame_no_push(repository: &mut RepositoryInvestigation, unnamed: &Unnamed) {
    for (at, event) in repository.events.iter_mut().enumerate() {
        if let Unnamed::Pushes(pushes) = unnamed
            && !pushes.contains(&at)
        {
            continue;
        }
        let by = utc_microseconds(&event.time).is_some().then(|| event.time.clone());
        for blob in std::mem::take(&mut event.first_arrival_of) {
            let reason = UnknownArrivalReason::CopyPartlyRead;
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
