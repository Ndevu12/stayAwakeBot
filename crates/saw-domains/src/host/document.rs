//! The audit document a program reads: the same outcomes the report renders.

use saw_model::documents::audit::{AuditDocument, AuditFinding, Rotation, RotationVerdict, Unfinished, AUDIT_SCHEMA_VERSION};
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use super::models::{
    display_rank, ids_of, incident_tier, persistence_surface_is_enumerable, response_order, rotation_safety, HygieneIssue,
    IncidentTier, RotationSafety, BLOCKED_ID, BLOCKED_SURFACE_ID, SURFACE_UNREADABLE_ID, VERIFY_BEFORE_ROTATE_IDS,
};
use super::outcome::{CheckOutcome, CheckState};

/// The most characters of one field the document keeps.
const FIELD_LIMIT: usize = 4000;

/// The page that says what a clean audit means.
pub const WHAT_A_CLEAN_AUDIT_MEANS: &str = "https://saw-docs.ndevuspace.com/go/clean-audit/";

/// Prepare one field the way the report prints it. Takes the text. Returns it made safe and, when
/// cut, marked as cut.
pub fn shown(text: &str) -> String {
    let out = plain(&SurrogateText::from(text), FIELD_LIMIT);
    if out.chars().count() < FIELD_LIMIT {
        out
    } else {
        out + " […]"
    }
}

/// State the rotation-safety sentence the report prints. Takes the findings. Returns it.
pub fn rotation_sentence(issues: &[HygieneIssue]) -> String {
    let ids = ids_of(issues);
    match rotation_safety(&ids) {
        RotationSafety::SafePendingCheck => "Rotation safety: safe once you confirm the item(s) below are yours — \
             if any is not, treat this as an incident and rotate LAST."
            .to_string(),
        RotationSafety::Safe => {
            "Rotation safety: persistence surface enumerated and clean — rotating credentials is safe.".to_string()
        }
        RotationSafety::UnsafeStaging => {
            let what = if incident_tier(&ids) == Some(IncidentTier::LeftOutsideAControl) {
                "a global resolution path was left outside a control"
            } else {
                "a staging artifact is in more than one place"
            };
            format!("Rotation safety: UNSAFE — {what}; inspect it before rotating any credential (note below).")
        }
        RotationSafety::UnsafePersistence => "Rotation safety: UNSAFE — active host persistence \
             detected; do NOT rotate any credential yet (runbook below)."
            .to_string(),
        RotationSafety::UnsafeUnknown => "Rotation safety: UNKNOWN — the persistence surface could not be \
             established, so treat credential rotation as UNSAFE until it is."
            .to_string(),
    }
}

/// The findings the report shows, by the rank they are shown at, each group worst first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingGroups {
    pub critical: Vec<HygieneIssue>,
    pub warning: Vec<HygieneIssue>,
    pub review: Vec<HygieneIssue>,
}

/// Group the findings the report shows. Takes the findings. Returns the critical, warning and review
/// groups, each worst first.
pub fn finding_groups(issues: &[HygieneIssue]) -> FindingGroups {
    let positions = grouped_positions(issues);
    let take = |group: &[usize]| group.iter().map(|&at| issues[at].clone()).collect();
    FindingGroups { critical: take(&positions[0]), warning: take(&positions[1]), review: take(&positions[2]) }
}

fn grouped_positions(issues: &[HygieneIssue]) -> [Vec<usize>; 3] {
    let worst_first = |mut group: Vec<usize>| {
        group.sort_by(|&a, &b| {
            (response_order(&issues[a].id), &issues[a].title).cmp(&(response_order(&issues[b].id), &issues[b].title))
        });
        group
    };
    let ranked = |rank: &str| {
        (0..issues.len()).filter(|&at| display_rank(&issues[at].id, &issues[at].severity) == rank).collect::<Vec<_>>()
    };
    let review = (0..issues.len()).filter(|&at| issues[at].severity == "info").collect();
    [worst_first(ranked("critical")), worst_first(ranked("warning")), worst_first(review)]
}

/// State what the audit's result covers. Takes the findings and what the process table did not
/// yield, or an empty text. Returns each note, in report order.
pub fn scope_notes(issues: &[HygieneIssue], processes_note: &str) -> Vec<String> {
    let ids = ids_of(issues);
    let mut parts = Vec::new();
    if !persistence_surface_is_enumerable() {
        parts.push("start-up entries are not all checked on this platform");
    } else if ids.iter().any(|id| [SURFACE_UNREADABLE_ID, BLOCKED_SURFACE_ID].contains(id)) {
        parts.push("the start-up entries above were not all read");
    }
    if incident_tier(&ids) == Some(IncidentTier::ActivePersistence) {
        parts.push("scope your response wider than this list");
    }
    let means = if parts.is_empty() { ".".to_string() } else { format!(" — {}.", parts.join("; ")) };
    let mut notes =
        vec![format!("Scope: this machine, not your online accounts. Not exhaustive{means} {WHAT_A_CLEAN_AUDIT_MEANS}")];
    if !processes_note.is_empty() {
        notes.push(capitalized(processes_note) + ".");
    }
    notes
}

/// Python's `str.capitalize`: the first character upper case, the rest lower case.
fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars.flat_map(char::to_lowercase)).collect(),
        None => String::new(),
    }
}

fn confidence(issue: &HygieneIssue, rank: &str) -> &'static str {
    if rank == "critical" {
        "confirmed"
    } else if VERIFY_BEFORE_ROTATE_IDS.contains(&issue.id.as_str()) {
        "weak"
    } else {
        "heuristic"
    }
}

fn described(issue: &HygieneIssue, rank: &str) -> AuditFinding {
    let kept = |text: &Option<String>| text.clone().filter(|text| !text.is_empty());
    AuditFinding {
        id: issue.id.clone(),
        severity: rank.to_string(),
        title: shown(&issue.title),
        detail: shown(&issue.detail),
        fix: shown(&issue.remediation),
        confidence: ["critical", "warning", "info"].contains(&rank).then(|| confidence(issue, rank).to_string()),
        command: kept(&issue.command),
        reference: kept(&issue.reference),
    }
}

fn verdict(issues: &[HygieneIssue], outcomes: &[CheckOutcome]) -> RotationVerdict {
    let safety = rotation_safety(&ids_of(issues));
    if safety.is_unsafe() {
        RotationVerdict::Unsafe
    } else if outcomes.iter().any(|outcome| outcome.state == CheckState::Blocked) {
        RotationVerdict::Incomplete
    } else if safety == RotationSafety::SafePendingCheck {
        RotationVerdict::SafeOnceConfirmed
    } else {
        RotationVerdict::Safe
    }
}

fn is_blocked_check(id: &str) -> bool {
    id == BLOCKED_ID || id == BLOCKED_SURFACE_ID
}

/// Describe an audit for a program to read. Takes each check's outcome and what the process table
/// did not yield, or an empty text. Returns the document.
pub fn as_document(outcomes: &[CheckOutcome], processes_note: &str) -> AuditDocument {
    let issues: Vec<HygieneIssue> = outcomes.iter().flat_map(|outcome| outcome.issues.iter().cloned()).collect();
    let groups = grouped_positions(&issues);
    let mut findings = Vec::new();
    for (positions, rank) in groups.iter().zip(["critical", "warning", "info"]) {
        findings.extend(positions.iter().map(|&at| described(&issues[at], rank)));
    }
    let grouped: Vec<usize> = groups.concat();
    for (at, issue) in issues.iter().enumerate() {
        if grouped.contains(&at) || is_blocked_check(&issue.id) {
            continue;
        }
        findings.push(described(issue, if issue.severity.is_empty() { "unknown" } else { &issue.severity }));
    }
    let incomplete = outcomes
        .iter()
        .filter(|outcome| outcome.state == CheckState::Blocked)
        .flat_map(|outcome| {
            outcome.issues.iter().filter(|issue| is_blocked_check(&issue.id)).map(|issue| Unfinished {
                probe: outcome.label.clone(),
                reason: shown(&issue.detail),
                title: shown(&issue.title),
                fix: shown(&issue.remediation),
            })
        })
        .collect();
    AuditDocument {
        schema_version: AUDIT_SCHEMA_VERSION,
        rotation: Rotation {
            verdict: verdict(&issues, outcomes),
            sentence: rotation_sentence(&issues),
            to_confirm: grouped
                .iter()
                .map(|&at| issues[at].id.clone())
                .filter(|id| VERIFY_BEFORE_ROTATE_IDS.contains(&id.as_str()))
                .collect(),
        },
        findings,
        incomplete,
        scope_notes: scope_notes(&issues, processes_note),
    }
}
