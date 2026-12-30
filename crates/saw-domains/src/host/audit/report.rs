//! What the audit's terminal report shows: the headline, the rotation verdict always, the incident
//! note the findings call for, what was not checked, the findings worst first, and the scope.

use saw_model::audit_report::{AuditReport, HeadlineKind, IncidentNote, ReportGroup, ReportItem, RotationMark};

use crate::host::document::{finding_groups, rotation_sentence, scope_notes, shown};
use crate::host::models::{
    credential_exposure_note, display_rank, ids_of, incident_response_sequence, incident_tier, left_outside_a_control_note, rotation_safety,
    unconfirmed_staging_note, HygieneIssue, IncidentTier, RotationSafety, BLOCKED_ID, BLOCKED_SURFACE_ID, SURFACE_ABSENT_ID, UNVERIFIED_PERSISTENCE_IDS,
};

/// Lay out the report of an audit's findings, given the sentences on what its result does not cover and
/// whether the audit already content-scanned what it found.
pub fn audit_report(issues: &[HygieneIssue], also_noted: &[String], content_scanned: bool) -> AuditReport {
    let ids = ids_of(issues);
    let safety = rotation_safety(&ids);
    let rotation_mark = match safety {
        RotationSafety::Safe | RotationSafety::SafePendingCheck => RotationMark::Safe,
        RotationSafety::UnsafeUnknown => RotationMark::Unknown,
        RotationSafety::UnsafePersistence | RotationSafety::UnsafeStaging => RotationMark::Unsafe,
    };
    let unverified_surface = if rotation_mark == RotationMark::Safe {
        Vec::new()
    } else {
        issues.iter().filter(|issue| UNVERIFIED_PERSISTENCE_IDS.contains(&issue.id.as_str()) && !is_blocked(&issue.id)).map(item).collect()
    };
    let found = finding_groups(issues);
    let groups: Vec<ReportGroup> = [
        ("CRITICAL", "act on this first", "critical", &found.critical),
        ("WARNINGS", "act on these", "warning", &found.warning),
        ("TO REVIEW", "weaker signals to verify / hygiene", "info", &found.review),
    ]
    .into_iter()
    .filter(|(.., items)| !items.is_empty())
    .map(|(heading, note, rank, items)| ReportGroup { heading, note, rank, items: items.iter().map(item).collect() })
    .collect();
    let (headline, headline_kind) = headline(issues, &groups);
    AuditReport {
        headline,
        headline_kind,
        rotation_mark,
        rotation_sentence: rotation_sentence(issues),
        unverified_surface,
        incident: if groups.is_empty() { None } else { incident_note(&ids, content_scanned) },
        not_checked: issues.iter().filter(|issue| not_checked(issue)).map(item).collect(),
        groups,
        scope_notes: scope_notes(issues, also_noted),
    }
}

fn is_blocked(id: &str) -> bool {
    id == BLOCKED_ID || id == BLOCKED_SURFACE_ID
}

/// Tell whether an issue says something was not checked and has no other place in the report: a
/// result about the start-up entries is disclosed beside the rotation verdict instead.
fn not_checked(issue: &HygieneIssue) -> bool {
    is_blocked(&issue.id) || (issue.severity == "unknown" && !UNVERIFIED_PERSISTENCE_IDS.contains(&issue.id.as_str()))
}

fn item(issue: &HygieneIssue) -> ReportItem {
    let verbatim = |text: &Option<saw_utils::encodings::surrogate_text::SurrogateText>| {
        text.as_ref().map(|text| text.with_surrogates_replaced()).filter(|text| !text.is_empty())
    };
    ReportItem {
        rank: display_rank(&issue.id, &issue.severity).to_string(),
        title: shown(&issue.title),
        detail: shown(&issue.detail),
        fix: shown(&issue.remediation),
        command: verbatim(&issue.command),
        reference: verbatim(&issue.reference),
    }
}

fn headline(issues: &[HygieneIssue], groups: &[ReportGroup]) -> (String, HeadlineKind) {
    let count: usize = groups.iter().map(|group| group.items.len()).sum();
    if count > 0 {
        let counts: Vec<String> = groups
            .iter()
            .map(|group| match (group.rank, group.items.len()) {
                ("critical", n) => format!("{n} critical"),
                ("warning", 1) => "1 warning".to_string(),
                ("warning", n) => format!("{n} warnings"),
                (_, n) => format!("{n} to review"),
            })
            .collect();
        let plural = if count == 1 { "" } else { "s" };
        return (format!("Local security hygiene — {count} finding{plural}: {}", counts.join(", ")), HeadlineKind::Counted);
    }
    let ids = ids_of(issues);
    let unrun = issues.iter().any(not_checked);
    let text = if ids.contains(&SURFACE_ABSENT_ID) {
        let also = if unrun { " Some checks did not run either." } else { "" };
        format!("Local security hygiene: nothing was found because nothing was there to examine.{also}")
    } else if ids.iter().any(|id| is_blocked(id)) || (unrun && !ids.iter().any(|id| UNVERIFIED_PERSISTENCE_IDS.contains(id))) {
        "Local security hygiene: nothing was found, and some checks did not run.".to_string()
    } else if ids.iter().any(|id| UNVERIFIED_PERSISTENCE_IDS.contains(id)) {
        "Local security hygiene: no findings, but the persistence surface is UNVERIFIED.".to_string()
    } else {
        return ("Local security hygiene: no issues found.".to_string(), HeadlineKind::AllClear);
    };
    (text, HeadlineKind::NotCovered)
}

/// Grade the incident note to the evidence: the numbered response only on active persistence, a
/// calm note on a lone exposure or a staging artifact, none for hygiene alone.
fn incident_note(ids: &[&str], content_scanned: bool) -> Option<IncidentNote> {
    let (head, steps, numbered) = match incident_tier(ids)? {
        IncidentTier::ActivePersistence => ("Active host persistence detected — respond in THIS order (rotate LAST):", incident_response_sequence(), true),
        IncidentTier::CredentialExposure => ("Credential exposure — no active host persistence detected:", credential_exposure_note(), false),
        IncidentTier::UnconfirmedStaging => (
            "The same staging artifact in more than one place — not evidence of a live implant:",
            unconfirmed_staging_note(content_scanned),
            false,
        ),
        IncidentTier::LeftOutsideAControl => (
            "A global resolution path was left outside a control — not evidence of a live implant:",
            left_outside_a_control_note(content_scanned),
            false,
        ),
    };
    Some(IncidentNote { head: head.to_string(), steps, numbered })
}
