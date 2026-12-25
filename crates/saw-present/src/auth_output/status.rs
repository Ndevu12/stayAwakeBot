//! What `saw auth status` prints: the sign-in, what it may do, and the gate of each GitHub action.

use saw_model::documents::auth_status::{AuthStatusDocument, IntentAccess, Upgrade};
use saw_model::identity::capabilities::sorted_names;
use saw_model::identity::gate::Decision;
use saw_model::identity::session::Session;
use saw_utils::json::writing::{to_string, Style};

use super::app::app_readiness;
use super::{joined, AppView, Drawing};

const AUTH_STATUS_SCHEMA_VERSION: u32 = 1;

/// Write the `auth-status` JSON document, indented.
pub fn status_document(session: &Session, decisions: &[Decision], app_configured: bool) -> String {
    let intents = decisions.iter().map(intent_access).collect();
    let document = AuthStatusDocument {
        schema_version: AUTH_STATUS_SCHEMA_VERSION,
        source: session.source.clone(),
        kind: Some(session.kind.to_string()),
        actor: session.actor.clone(),
        live: session.live,
        scopes: session.scopes.as_ref().map(|scopes| scopes.iter().cloned().collect()),
        capabilities: session.capabilities.as_ref().map(sorted_names),
        app_configured,
        intents,
    };
    to_string(&document, Style::INDENTED).unwrap_or_default()
}

/// Record one action's gate for the document.
fn intent_access(decision: &Decision) -> IntentAccess {
    IntentAccess {
        intent: decision.intent.as_str().to_string(),
        allowed: decision.allowed,
        missing: decision.missing.iter().map(|capability| capability.as_str().to_string()).collect::<std::collections::BTreeSet<_>>().into_iter().collect(),
        reason: if decision.allowed { String::new() } else { decision.reason.clone() },
        upgrades: decision.upgrades.iter().map(|path| Upgrade { kind: path.kind.to_string(), detail: path.detail.clone(), command: Some(path.command.clone()) }).collect(),
    }
}

/// Write what `saw auth status` prints for a machine with no sign-in.
pub fn signed_out_status(app: &AppView, drawing: Drawing) -> String {
    let mut lines = vec![drawing.painted("• no GitHub credential", "info") + " — public scans still work"];
    lines.extend(drawing.block("authenticate to clone private repos and open PRs:", 2));
    lines.push(drawing.command_line("gh auth login", 6));
    lines.push(drawing.command_line("saw auth app register", 6));
    lines.extend(app_readiness(app, drawing));
    joined(&lines)
}

/// Write what `saw auth status` prints for a sign-in and the gate of each action.
pub fn signed_in_status(session: &Session, decisions: &[Decision], app: &AppView, drawing: Drawing) -> String {
    let who = session.actor.as_deref().or(session.source.as_deref()).unwrap_or("?");
    let source = session.source.as_deref().unwrap_or("None");
    let detail = if session.live { String::new() } else { format!(" — {}", if session.detail.is_empty() { "not live" } else { &session.detail }) };
    let mut lines = vec![format!("{} credential: {source} as {who}{detail}", mark(session.live, drawing))];
    if let Some(scopes) = &session.scopes {
        let named = scopes.iter().cloned().collect::<Vec<_>>().join(", ");
        lines.extend(drawing.block(&format!("classic scopes: {}", if named.is_empty() { "(none)" } else { &named }), 2));
    } else if let Some(capabilities) = &session.capabilities {
        lines.extend(drawing.block(&format!("capabilities: {}", sorted_names(capabilities).join(", ")), 2));
    } else {
        lines.extend(drawing.block("capabilities: unknown (fine-grained PAT?) — delivery will classify push failures", 2));
    }
    lines.extend(app_readiness(app, drawing));
    lines.push(String::new());
    lines.push(drawing.painted("intent gate", "info"));
    for decision in decisions {
        lines.extend(gate_lines(decision, drawing));
    }
    joined(&lines)
}

/// List one action's gate: its mark, and what it lacks and how to get it when refused.
fn gate_lines(decision: &Decision, drawing: Drawing) -> Vec<String> {
    let mut lines = vec![format!("  {} {}", mark(decision.allowed, drawing), decision.intent.as_str())];
    if decision.allowed {
        return lines;
    }
    if !decision.missing.is_empty() {
        let missing: Vec<&str> = decision.missing.iter().map(|capability| capability.as_str()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
        lines.extend(drawing.block(&format!("missing: {}", missing.join(", ")), 6));
    }
    for path in &decision.upgrades {
        if !path.detail.is_empty() {
            lines.extend(drawing.marked(&path.detail, 6, "→ ", "info"));
        }
        if !path.command.is_empty() {
            lines.push(drawing.command_line(&path.command, 8));
        }
    }
    lines
}

/// Mark a yes in green and a no in red.
fn mark(yes: bool, drawing: Drawing) -> String {
    if yes { drawing.painted("✓", "ok") } else { drawing.painted("✗", "warning") }
}
