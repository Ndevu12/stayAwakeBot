//! Keeps what a push check verified, and what it left to read, in the push record.

use std::collections::{HashMap, HashSet};

use saw_engine::ledger::push_record::{MAX_PENDING, PushRecord};
use saw_engine::records::Records;
use saw_git::pushed::{Introduced, Role};
use saw_utils::data_value::Value;

use super::progress::{Key, Progress, key_of};

/// What keeping the record left: the versions not read in this push and how much could not be kept.
pub(super) struct Kept {
    pub left: Vec<Introduced>,
    pub unread: Vec<Introduced>,
    pub still: Vec<Introduced>,
    pub unlisted: usize,
    pub dropped: usize,
    pub saved: bool,
}

/// Mark the verified versions, keep what is left to read and the commits still to list, and save the record.
pub(super) fn keep(progress: &Progress, record: &mut PushRecord, records: &Records) -> Kept {
    let not_done = |entry: &&Introduced| !progress.done.contains(&key_of(entry));
    let not_read = |entry: &&Introduced| progress.unread.contains(&key_of(entry));
    let left: Vec<Introduced> = progress.queue.iter().filter(not_done).cloned().collect();
    let unread: Vec<Introduced> = progress.queue.iter().filter(not_read).cloned().collect();
    let still: Vec<Introduced> = progress.earlier.iter().filter(|entry| not_done(entry) || not_read(entry)).cloned().collect();
    for (path, oid) in &progress.verified {
        record.mark_verified(path, &oid.as_str().into());
    }
    let carry = once_each(left.iter().chain(&unread).chain(&still));
    record.pending = carry.iter().take(MAX_PENDING).map(|entry| pending_entry(entry, progress.from_history.contains(&key_of(entry)))).collect();
    let mut waiting: Vec<(String, Vec<String>, Role)> = Vec::new();
    let mut named: HashSet<String> = HashSet::new();
    let earlier = progress.unlisted_earlier.iter().filter(|(commit, _, _)| !progress.listed.contains(commit)).map(|(commit, parents, role)| (commit, parents, role.kept()));
    let now = progress.unlisted_now.iter().map(|(commit, parents, _)| (commit, parents, Role::History));
    let trees = progress.scope.iter().flat_map(|scope| &scope.trees).collect::<HashSet<_>>();
    let unjudged = progress.unjudged.iter().filter(|(commit, _, _)| !trees.contains(commit)).map(|(commit, parents, role)| (commit, parents, role.kept()));
    for (commit, parents, role) in earlier.chain(now).chain(unjudged) {
        if named.insert(commit.clone()) {
            waiting.push((commit.clone(), parents.clone(), role));
        }
    }
    record.unlisted = waiting.iter().take(MAX_PENDING).map(unlisted_entry).collect();
    let dropped = carry.len().saturating_sub(MAX_PENDING) + waiting.len().saturating_sub(MAX_PENDING);
    let saved = record.save(records).is_ok();
    Kept { left, unread, still, unlisted: waiting.len(), dropped, saved }
}

/// Keep each version once, at its first place, as its last entry holds it.
fn once_each<'e>(entries: impl Iterator<Item = &'e Introduced>) -> Vec<Introduced> {
    let mut place: HashMap<Key, usize> = HashMap::new();
    let mut kept: Vec<Introduced> = Vec::new();
    for entry in entries {
        match place.get(&key_of(entry)) {
            Some(at) => kept[*at] = entry.clone(),
            None => {
                place.insert(key_of(entry), kept.len());
                kept.push(entry.clone());
            }
        }
    }
    kept
}

fn pending_entry(entry: &Introduced, from_history: bool) -> Value {
    let role = if from_history { Role::History } else { entry.role.kept() };
    Value::map(vec![
        (Value::plain_text("path"), Value::text(entry.path.clone())),
        (Value::plain_text("oid"), Value::plain_text(&entry.oid)),
        (Value::plain_text("commit"), Value::plain_text(&entry.commit)),
        (Value::plain_text("link"), Value::Bool(entry.link)),
        (Value::plain_text("role"), Value::plain_text(role.as_text())),
    ])
}

fn unlisted_entry((commit, parents, role): &(String, Vec<String>, Role)) -> Value {
    Value::map(vec![
        (Value::plain_text("commit"), Value::plain_text(commit)),
        (Value::plain_text("parents"), Value::list(parents.iter().map(|parent| Value::plain_text(parent)).collect())),
        (Value::plain_text("role"), Value::plain_text(role.as_text())),
    ])
}
