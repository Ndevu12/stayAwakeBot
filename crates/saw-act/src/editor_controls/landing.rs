//! Confirms an edited settings text differs from the one read only where the plan aimed.

use std::collections::BTreeSet;

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::json::reading::loads;
use saw_utils::jsonc::load_jsonc;

use super::Planned;

fn as_object(text: &str) -> Option<Value> {
    load_jsonc(text).ok().flatten().filter(|value| value.as_map().is_some())
}

fn top_level_keys(object: &Value) -> BTreeSet<Vec<u32>> {
    object.as_map().map(|entries| entries.iter().filter_map(|(key, _)| key.to_surrogate_text()).map(|key| key.code_points()).collect()).unwrap_or_default()
}

fn value_under(object: &Value, key: &[u32]) -> Value {
    let key = SurrogateText::from_code_points(key.to_vec());
    object.get_by(key.view()).unwrap_or(Value::Null)
}

/// Tell whether the edited text holds each planned value and changed no other top-level key.
pub fn lands_where_it_was_aimed(before: &str, after: &str, planned: &[Planned]) -> bool {
    let (Some(was), Some(now)) = (as_object(before), as_object(after)) else { return false };
    let mut heads = BTreeSet::new();
    for step in planned {
        let Some((last, leading)) = step.path.split_last() else { return false };
        let Ok(wanted) = loads(&step.edit.value) else { return false };
        let mut holder = now.clone();
        for name in leading {
            let Some(inner) = holder.as_map().and(holder.get(name)) else { return false };
            holder = inner;
        }
        if !holder.as_map().is_some_and(|_| holder.get(last).is_some_and(|held| held.same_value(&wanted))) {
            return false;
        }
        heads.insert(step.path[0].chars().map(u32::from).collect::<Vec<u32>>());
    }
    let moved: BTreeSet<Vec<u32>> =
        top_level_keys(&was).union(&top_level_keys(&now)).filter(|key| !value_under(&was, key).same_value(&value_under(&now, key))).cloned().collect();
    moved == heads
}
