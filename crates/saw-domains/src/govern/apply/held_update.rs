//! Applies a checked update while the holding folder is held, refusing after an interrupted apply,
//! for a replaced check or overlapping folders, and for a held update the user has not let in.

use std::path::{Path, PathBuf};

use saw_git::governed::holding;
use saw_model::documents::govern::GovernField;
use saw_utils::data_value::Value;

use super::super::held::{HELD_VERDICTS, INFECTED, folder_name};
use super::super::prepare::Answer;
use super::super::prepare::seams::APPLIES_AN_UPDATE_LEFT_IN_PROGRESS;
use super::{FOLDER_MAY_HAVE_CHANGED, Governing, HELD, HOLDING_UNUSABLE, NO_CHECKED_UPDATE, NOTHING_TO_APPLY, NOT_BROUGHT_IN, applied, interrupted, is_set, read_state, replaced, replayed, text};
use super::ApplyRequest;

const REPLAYED: &str = "replayed";
const UNCARRIED: &str = "uncarried-in-progress";
const CANNOT_CARRY: &str = "the update stops for conflicts that cannot be brought into the folder";
const INTERRUPTED: &str = "an earlier apply of this folder was interrupted";

/// Apply while holding the holding folder.
pub(super) fn apply_held(governing: &Governing<'_>, request: &ApplyRequest<'_>) -> Answer {
    let (repo, into) = (Path::new(request.repo), Path::new(request.into));
    if let Some(matches) = interrupted::interrupted_apply(governing, repo) {
        governing.status.write(repo, "finished", None, &[INTERRUPTED.to_string()], None);
        let (mut fields, code) = applied(false, &format!("{INTERRUPTED}, so the folder may have changed"), FOLDER_MAY_HAVE_CHANGED);
        fields.push(GovernField::Matches(matches));
        return (fields, code);
    }
    let Some(state) = read_state(into) else { return applied(false, NO_CHECKED_UPDATE, NOTHING_TO_APPLY) };
    let places: Vec<PathBuf> = ["top", "git_dir"].iter().filter_map(|key| text(&state, key)).map(PathBuf::from).collect();
    if let Some(refused) = holding::overlaps(into, &places) {
        return applied(false, refused, HOLDING_UNUSABLE);
    }
    if request.expect.is_some_and(|expect| text(&state, "state_id").as_deref() != Some(expect)) {
        return replaced();
    }
    let mode = text(&state, "mode").unwrap_or_default();
    if mode == UNCARRIED {
        let left_out = text(&state, "left_out").filter(|left_out| !left_out.is_empty());
        return applied(false, left_out.as_deref().unwrap_or(CANNOT_CARRY), NOT_BROUGHT_IN);
    }
    let verdict = text(&state, "verdict");
    let mut accepted = None;
    if !is_set(state.get("releasable")) {
        if let Some(refused) = refuse_let_in(repo, &state, request.accept, request.confirm) {
            return applied(false, refused, HELD);
        }
        accepted = verdict.clone().filter(|verdict| HELD_VERDICTS.contains(&verdict.as_str()));
    }
    if mode == REPLAYED {
        return replayed::apply_replayed(governing, repo, into, &state, accepted.as_deref());
    }
    applied(false, APPLIES_AN_UPDATE_LEFT_IN_PROGRESS, NOT_BROUGHT_IN)
}

/// Say why a held update cannot be let in, None when it can.
fn refuse_let_in(repo: &Path, state: &Value, accept: Option<&str>, confirm: Option<&str>) -> Option<&'static str> {
    let verdict = text(state, "verdict");
    if !verdict.as_deref().is_some_and(|verdict| HELD_VERDICTS.contains(&verdict)) && !is_set(state.get("asks")) {
        return Some("the check did not finish, so there is nothing checked to let in");
    }
    let Some(accept) = accept.filter(|accept| !accept.is_empty()) else { return Some("saw held this update; review it, then let it in with --accept and its commit") };
    if Some(accept) != text(state, "commit").as_deref() {
        return Some("this is not the update saw checked; check it again");
    }
    if verdict.as_deref() == Some(INFECTED) && confirm != Some(folder_name(repo).as_str()) {
        return Some("to let in an infected update, type the folder's name with --confirm");
    }
    None
}
