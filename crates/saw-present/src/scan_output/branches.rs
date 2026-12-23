//! Which branches carry a finding in history, and how to remove saw's own fix branches.

use saw_model::documents::scan::TargetResult;
use saw_model::fix_branch::is_fix_branch;

use super::notes::named;

/// Say which branches carry a finding. Takes their short names, the command that removes saw's fix
/// branches as the surface shows it, and the surface's encoding. Returns the line, naming that
/// command when only saw's own fix branches carry the finding.
pub fn carried_by(refs: &[String], discard: &str, encode: impl Fn(&str) -> String) -> String {
    let shown = named(&refs.iter().map(|branch| encode(branch)).collect::<Vec<_>>());
    if !refs.iter().all(|branch| is_fix_branch(branch)) {
        return format!("on: {shown}");
    }
    let which = if refs.len() == 1 {
        "saw's own fix branch; once the base branch is clean, remove it"
    } else {
        "saw's own fix branches; once the base branch is clean, remove them"
    };
    format!("only on: {shown} — {which} with {discard}")
}

/// Build the command that removes saw's fix branches from one target. Takes the target's result.
/// Returns the command.
pub fn discard_command(result: &TargetResult) -> String {
    let remote = if result.source == "remote" { " --remote" } else { "" };
    let target = result.target.as_replaced_str();
    let target = if target.is_empty() { "." } else { &target };
    format!("saw discard --branch{remote} {target}")
}
