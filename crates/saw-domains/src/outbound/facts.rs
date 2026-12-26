//! States what a push check established, for its report.

use std::collections::HashSet;

use saw_git::pushed::{PushScope, Role};
use saw_model::push_check::{FinishLater, FoundAt, PushCheckFacts, PushVerdict};
use saw_utils::encodings::surrogate_text::SurrogateText;

use super::keeping::Kept;
use super::progress::{Progress, key_of};

/// Name the push's place and what the report says of it.
pub(super) struct Shown<'s> {
    pub remote: &'s str,
    pub display: &'s str,
    pub record_unreadable: bool,
}

/// State the facts the report gives, from what the check read and what the record kept.
pub(super) fn facts_of(progress: &Progress, scope: &PushScope, kept: &Kept, shown: &Shown<'_>) -> PushCheckFacts {
    let found = |role: Role| -> Vec<FoundAt> { progress.confirmed.iter().filter(|(_, _, found)| *found == role).map(|(finding, commit, _)| (finding.clone(), commit.clone())).collect() };
    let mut in_this_push = found(Role::NewWork);
    in_this_push.extend(found(Role::Served));
    let in_earlier_work = found(Role::EarlierWork);
    let history_paths: HashSet<&SurrogateText> = progress.from_history.iter().map(|(path, _)| path).collect();
    let made_here = !in_earlier_work.is_empty() || found(Role::NewWork).iter().any(|(finding, _)| !history_paths.contains(&finding.path));
    let mut suspicious: Vec<SurrogateText> = Vec::new();
    for path in &progress.suspicious {
        if !suspicious.contains(path) {
            suspicious.push(path.clone());
        }
    }
    let confirmed = !progress.confirmed.is_empty();
    let missing = kept.left.len() + kept.unread.len();
    let verdict = if missing > 0 || !scope.complete || !progress.push_read || progress.unjudged.iter().any(|(_, _, role)| !role.is_earlier()) {
        let later = if kept.saved && (missing > 0 || kept.unlisted > 0) && kept.dropped == 0 {
            FinishLater::NextPush
        } else if kept.dropped > 0 || !kept.saved {
            FinishLater::NotKept
        } else {
            FinishLater::Unsaid
        };
        let own: Vec<_> = progress.queue.iter().filter(|entry| matches!(entry.role, Role::NewWork | Role::Served)).collect();
        let own_waiting = progress.unlisted_now.iter().chain(&progress.unjudged).any(|(_, _, role)| matches!(role, Role::NewWork | Role::Served));
        let own_changes_clean = !own.is_empty()
            && !own_waiting
            && in_this_push.is_empty()
            && progress.suspicious.is_empty()
            && own.iter().all(|entry| progress.done.contains(&key_of(entry)) && !progress.unread.contains(&key_of(entry)));
        PushVerdict::NotFullyChecked { own_changes_clean, later }
    } else if confirmed {
        PushVerdict::Confirmed
    } else {
        PushVerdict::Read {
            checked: progress.queue.iter().filter(|entry| progress.done.contains(&key_of(entry))).count(),
            read_in_part: progress.read_in_part,
            outside_git: progress.outside_git,
            submodules: scope.submodules,
            links_not_held: scope.links_not_held.len(),
            merges: !scope.merges.is_empty(),
        }
    };
    let earlier_waiting = !kept.still.is_empty() || kept.unlisted > 0;
    PushCheckFacts {
        remote: shown.remote.to_string(),
        display: shown.display.to_string(),
        in_this_push,
        in_earlier_work,
        in_history: found(Role::History),
        in_earlier_history: found(Role::EarlierHistory),
        made_here,
        suspicious,
        verdict,
        earlier_still_running: !kept.still.is_empty() || !progress.unlisted_earlier.is_empty() || progress.unjudged.iter().any(|(_, _, role)| role.is_earlier()),
        earlier_not_kept: kept.dropped > 0 || (earlier_waiting && !kept.saved) || shown.record_unreadable,
    }
}
