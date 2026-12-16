//! The lines `saw harden` prints.

use saw_model::editor_controls::EditorsTakenBack;

/// The line printed when `--ide` comes without `--take-back`.
pub const IDE_WITHOUT_TAKE_BACK: &str = "--ide goes with --take-back: `saw harden --take-back --ide`.";

const EDITORS_GIVEN_BACK: &str =
    "The editor settings saw changed are back as they were. `saw watch` leaves them until you run `saw harden` again.";
const EDITORS_KEPT: &str = "An editor setting was left as it is. Run `saw audit`.";
const EDITORS_NOT_BACK: &str = "An editor setting saw changed could not be put back. Run `saw harden --take-back` again.";
const EDITORS_NOT_LOOKED_UP: &str =
    "The editor settings saw changed could not be looked up, so they were left as they are. Run `saw audit`.";

/// Name what `saw harden` is doing while it works.
pub fn harden_working_label(take_back: bool) -> &'static str {
    if take_back { "taking saw's controls back…" } else { "putting saw's controls in place…" }
}

/// Write the report of giving the editor controls back.
pub fn editors_given_back_report(back: Option<&EditorsTakenBack>) -> String {
    let Some(back) = back.filter(|back| !back.unreadable_record) else { return EDITORS_NOT_LOOKED_UP.into() };
    if !back.failed.is_empty() {
        return EDITORS_NOT_BACK.into();
    }
    if back.kept.is_empty() { EDITORS_GIVEN_BACK.into() } else { format!("{EDITORS_GIVEN_BACK}\n\n{EDITORS_KEPT}") }
}
