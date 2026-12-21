//! What `saw doctor` prints: whether `saw` runs this copy, the GitHub sign-in and what it may open,
//! whether saw's CI health tools are installed, and whether saw keeps its records.

use saw_model::documents::doctor::DoctorDocument;
use saw_model::identity::capabilities::sorted_names;
use saw_model::identity::gate::Decision;
use saw_model::identity::session::Session;
use saw_utils::json::writing::{to_string, Style};

const DOCTOR_SCHEMA_VERSION: u32 = 1;

/// What the self-check found.
pub struct DoctorFindings<'a> {
    pub saw_on_path: Option<String>,
    pub session: &'a Session,
    pub open_fix_pr: &'a Decision,
    pub open_guard_pr: &'a Decision,
    pub app_configured: bool,
    pub app_config_path: String,
    pub health_tools_installed: bool,
    pub records_not_kept: Option<&'a str>,
    pub version: &'a str,
}

/// Write the `doctor` JSON document, indented.
pub fn doctor_document(found: &DoctorFindings<'_>) -> String {
    let document = DoctorDocument {
        schema_version: DOCTOR_SCHEMA_VERSION,
        saw_on_path: found.saw_on_path.clone(),
        credential: found.session.source.clone(),
        actor: found.session.actor.clone(),
        live: found.session.live,
        scopes: found.session.scopes.as_ref().map(|scopes| scopes.iter().cloned().collect()),
        capabilities: found.session.capabilities.as_ref().map(sorted_names),
        app_configured: found.app_configured,
        open_fix_pr: found.open_fix_pr.allowed,
        open_guard_pr: found.open_guard_pr.allowed,
        health_scripts_installed: found.health_tools_installed,
        records_kept: found.records_not_kept.is_none(),
        version: found.version.to_string(),
    };
    to_string(&document, Style::INDENTED).unwrap_or_default()
}

/// Write the self-check's lines, only its problems when quiet, or `ok` when it found none.
pub fn doctor_report(found: &DoctorFindings<'_>, quiet: bool) -> String {
    let lines = doctor_lines(found);
    if !quiet {
        return lines.join("\n");
    }
    let problems: Vec<&str> = lines.iter().map(String::as_str).filter(|line| line.starts_with('✗')).collect();
    if problems.is_empty() { "ok".to_string() } else { problems.join("\n") }
}

/// List every line of the self-check.
fn doctor_lines(found: &DoctorFindings<'_>) -> Vec<String> {
    let session = found.session;
    let mut lines = vec![format!("{} saw resolves to: {}", mark(found.saw_on_path.is_some()), found.saw_on_path.as_deref().unwrap_or("NOT FOUND on PATH"))];
    if let Some(not_kept) = found.records_not_kept {
        lines.push(format!("{} {not_kept}", mark(false)));
    }
    if !session.signed_in {
        lines.push("• No GitHub credential. Scans of public repositories and `saw audit` work without one; private repositories and fix or guard pull requests need one.".to_string());
        lines.push("  Run `gh auth login`, or `saw auth app register` to use a saw GitHub App.".to_string());
    } else {
        lines.extend(signed_in_lines(found));
    }
    lines.push(if found.health_tools_installed {
        format!("{} saw's CI health tools are installed", mark(true))
    } else {
        format!("{} saw's CI health tools are not installed. Reinstall saw.", mark(false))
    });
    lines.push(format!("• version: {}", found.version));
    lines.push("• `saw auth status` shows everything the credential can do".to_string());
    lines
}

/// List the sign-in's lines: who it is, and whether it can open fix and guard pull requests.
fn signed_in_lines(found: &DoctorFindings<'_>) -> Vec<String> {
    let session = found.session;
    let who = session.actor.as_deref().unwrap_or("?");
    let mut lines = vec![format!("{} GitHub credential: {} as {who}", mark(session.live), session.source.as_deref().unwrap_or("None"))];
    if let Some(scopes) = &session.scopes {
        let named = scopes.iter().cloned().collect::<Vec<_>>().join(", ");
        lines.push(format!("  scopes: {}", if named.is_empty() { "(none)" } else { &named }));
    }
    lines.push(format!("{} can open fix pull requests", mark(found.open_fix_pr.allowed)));
    if !found.open_fix_pr.allowed {
        lines.push("  It needs write access to repository contents and pull requests.".to_string());
    }
    lines.push(format!("{} can open guard pull requests", mark(found.open_guard_pr.allowed)));
    if !found.open_guard_pr.allowed {
        lines.push("  It also needs permission to change workflow files.".to_string());
        lines.extend(found.open_guard_pr.upgrades.iter().filter(|path| !path.command.is_empty()).map(|path| format!("  → {}", path.command)));
    }
    if found.app_configured {
        lines.push(format!("✓ a saw GitHub App is set up ({})", found.app_config_path));
    }
    lines
}

/// Mark a yes or a no.
fn mark(yes: bool) -> &'static str {
    if yes { "✓" } else { "✗" }
}
