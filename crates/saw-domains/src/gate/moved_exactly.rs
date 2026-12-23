//! Whether a workflow moved to a release changed only in what the release decides.

use std::collections::HashSet;

use saw_utils::data_value::Value;
use saw_utils::yaml;

use super::pin_rewrite::{installed_at, DECIDED_BY_THE_RELEASE, LOCK_COMMIT_KEY};
use super::refs::saw_guard_ref;
use super::release_pin::ReleasePin;
use super::value_text::folded_text;

/// Where a value of each workflow sits and whether it was taken for a step, for a pair already compared.
type Pair = (bool, (usize, usize), (usize, usize));

/// Tell whether two texts are one workflow, its SAW Guard steps on a release in the second.
pub fn moved_exactly(before: &str, after: &str, pin: &ReleasePin) -> bool {
    match (yaml::load(before), yaml::load(after)) {
        (Ok(before), Ok(after)) => Comparison { pin, compared: HashSet::new() }.same(&before, &after, false),
        _ => false,
    }
}

/// Tell whether the release decides an input of the action.
pub fn decided_by_the_release(name: &Value) -> bool {
    DECIDED_BY_THE_RELEASE.contains(&folded_text(name).as_str())
}

struct Comparison<'a> {
    pin: &'a ReleasePin,
    compared: HashSet<Pair>,
}

impl Comparison<'_> {
    /// Compare two values, a step's or any other.
    fn same(&mut self, before: &Value, after: &Value, is_a_step: bool) -> bool {
        match (before, after) {
            (Value::Map(old), Value::Map(new)) => {
                if !self.compared.insert((is_a_step, old.identity(), new.identity())) {
                    return true;
                }
                let of_the_gate = is_a_step && saw_guard_ref(before.get("uses")).is_some();
                let old: Vec<(Value, Value)> = if of_the_gate { old.iter().filter_map(without_decided_inputs).collect() } else { old.iter().collect() };
                old.len() == new.len() && old.iter().zip(new.iter()).all(|((key, held), (new_key, now))| key.same_value(&new_key) && self.same_entry(key, held, &now, of_the_gate))
            }
            (Value::List(old), Value::List(new)) => {
                !self.compared.insert((is_a_step, old.identity(), new.identity())) || (old.len() == new.len() && old.iter().zip(new.iter()).all(|(held, now)| self.same(&held, &now, is_a_step)))
            }
            (Value::Text(held), Value::Text(now)) => held == now || installed_at(held, self.pin) == *now,
            _ => before.same_value(after),
        }
    }

    /// Compare one entry of a mapping, a pin of the action or of its lock against the release.
    fn same_entry(&mut self, key: &Value, held: &Value, now: &Value, of_the_gate: bool) -> bool {
        let pinned = |reference: Option<String>| reference.is_some_and(|reference| reference == self.pin.commit);
        match key.as_text() {
            Some("uses") if of_the_gate => pinned(saw_guard_ref(Some(now.clone()))),
            Some(LOCK_COMMIT_KEY) if !held.same_value(now) => pinned(now.as_text().map(String::from)),
            _ => self.same(held, now, key.as_text() == Some("steps")),
        }
    }
}

/// Leave out of a step's `with:` what the release decides, and the whole entry when nothing else was in it.
fn without_decided_inputs((key, held): (Value, Value)) -> Option<(Value, Value)> {
    let Some(inputs) = held.as_map().filter(|_| key.as_text() == Some("with")) else { return Some((key, held)) };
    let kept: Vec<(Value, Value)> = inputs.iter().filter(|(name, _)| !decided_by_the_release(name)).collect();
    if kept.len() == inputs.len() {
        return Some((key, held));
    }
    (!kept.is_empty()).then(|| (key, Value::map(kept)))
}
