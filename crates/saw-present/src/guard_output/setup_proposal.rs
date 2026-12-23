//! Writes the pull request that proposes a repository's gate: its title, its body and the commit it carries.

use saw_model::gate::{SetupAction, SetupPlan, SetupProposal};
use saw_utils::characters::first_characters;
use saw_utils::safe_text::code;

use super::{SAW_GUARD_ACTION, SAW_GUARD_NAME};

/// The most characters of a path the body shows.
const PATH_SHOWN: usize = 300;

/// What the gate's jobs do, and the steps a pull request cannot take for the operator.
const JOBS_AND_HARDENING: &str = "\
- **Gate job** (`saw-guard`): scans PRs/pushes and reports what it finds — a PR comment, a code-scanning alert and a run artifact. It **cannot push to this repository** (`contents: read`).
- **Remediation job** (`remediate`): opens ONE rolling `security/auto-clean` fix PR. It is the only job that can push, and it is reachable only once the scan has already reported an infected verdict — so on a clean run nothing here holds write access. The gate stays **red until that fix PR is merged**: remediation opens the fix, it does not make the check pass.
- **Pin-drift job** (`pin-drift`): weekly (+ manual) it files ONE self-closing issue if the pinned SAW Guard release falls behind (`issues: write` only).

### Please finish the hardening (a PR can't set these):
- [ ] Mark the **saw-guard** check **required** in branch protection.
- [ ] Add **CODEOWNERS** on `.github/**` (and `config/security.yml`, if used).
- [ ] Enable **Settings → Actions → General → “Allow GitHub Actions to create and approve pull requests”** so the gate can open the fix PR.
- [ ] *(optional)* add a **`GH_SECURITY_TOKEN`** secret (a PAT with repo + PR scope) so the fix PR itself gets scanned — a PR opened with the built-in token does not re-trigger this gate.

_A PR opened by a bot token may not trigger the new workflow on this PR — push an empty commit to run the gate on itself. This is a single rolling PR; re-runs update it._";

/// Write the title, body and commit message that propose a planned change.
pub fn setup_proposal(plan: &SetupPlan) -> SetupProposal {
    let (title, does, verb) = match plan.action {
        SetupAction::Create => (format!("install the {SAW_GUARD_NAME} gate"), "Installs", "install"),
        SetupAction::Repair => ("the worm gate reports its findings and holds no standing write".to_string(), "Rewrites the configuration of", "repair"),
        SetupAction::Revise => (format!("update the {SAW_GUARD_NAME} inputs"), "Updates the inputs of", "update the inputs of"),
        _ => (format!("update the {SAW_GUARD_NAME} pin"), "Updates the pin of", "update"),
    };
    let commit = plan.pinned_to.as_deref().unwrap_or_default();
    let short = first_characters(commit, 12);
    let whole = if commit.chars().count() == 40 { format!(" (`{commit}`)") } else { String::new() };
    let mut lines = vec![format!("{does} the **{SAW_GUARD_NAME}** CI gate — opened by `saw guard setup`."), String::new()];
    lines.extend(plan.changes.iter().map(|change| format!("- **File:** {}", code(&change.path, PATH_SHOWN))));
    match (plan.action, &plan.detail) {
        (SetupAction::Repair, Some(detail)) => lines.push(format!("- **Replaced because** the gate {detail}. Jobs and settings this file carried beyond the gate itself are not preserved — review the diff.")),
        (_, Some(detail)) => lines.push(format!("- **Still worth your attention:** the gate {detail}.")),
        _ => {}
    }
    lines.push(format!("- **Pin:** `{SAW_GUARD_ACTION}@{short}…`{whole}"));
    if let Some(scanner) = &plan.scanner_to {
        let before = plan.scanner_from.as_ref().map(|from| format!("`{from}` → ")).unwrap_or_default();
        lines.push(format!("- **saw version:** {before}`{scanner}`, the one this {SAW_GUARD_NAME} release installs"));
    }
    lines.push(JOBS_AND_HARDENING.to_string());
    SetupProposal {
        title: format!("ci(security): {title}"),
        body: lines.join("\n"),
        commit_message: format!("ci(security): {verb} the {SAW_GUARD_NAME} gate\n\nPin {SAW_GUARD_ACTION}@{short}. Opened by `saw guard setup`."),
    }
}
