//! The App section of `saw auth status` and what `saw auth app show` prints.

use saw_platform::network::github::app_settings::{install_url, settings_url};

use super::{joined, AppFile, AppView, Drawing};

/// Show the App's settings and whether it is ready to mint tokens, nothing when no App is set up.
pub fn app_readiness(app: &AppView, drawing: Drawing) -> Vec<String> {
    if !app.configured {
        return Vec::new();
    }
    let file = app.file.clone().unwrap_or_default();
    let mut lines = vec![String::new(), drawing.painted("StayAwakeBot App", "info")];
    if let Some(label) = file.name.as_ref().or(file.slug.as_ref()) {
        let suffix = match (&file.slug, &file.name) {
            (Some(slug), Some(_)) => format!(" ({slug})"),
            _ => String::new(),
        };
        lines.extend(drawing.block(&format!("{label}{suffix}"), 2));
    }
    lines.extend(drawing.marked(&app.config_path, 2, "config: ", "info"));
    if file.installation_id.is_none() && !app.installation_in_environment {
        lines.extend(drawing.marked("registered but not installed yet", 2, "⚠ ", "warning"));
        lines.push(drawing.command_line(&install_url(file.slug.as_deref()), 4));
    } else {
        lines.extend(drawing.marked("ready to mint installation tokens", 2, "✓ ", "ok"));
    }
    lines
}

/// Write what `saw auth app show` prints, with whether an App is set up.
pub fn app_show(app: &AppView, drawing: Drawing) -> (String, bool) {
    let Some(file) = &app.file else {
        if !app.configured {
            let mut lines = vec![drawing.painted("• no StayAwakeBot GitHub App configured", "info")];
            lines.extend(drawing.marked("saw auth app register", 2, "→ ", "info"));
            return (joined(&lines), false);
        }
        return (drawing.painted("✓ App configured via environment (GH_APP_*)", "ok"), true);
    };
    (joined(&app_file_lines(app, file, drawing)), true)
}

/// List the App file's fields and how to install the App on more accounts.
fn app_file_lines(app: &AppView, file: &AppFile, drawing: Drawing) -> Vec<String> {
    let slug = file.slug.as_deref();
    let mut lines = vec![drawing.painted(&format!("✓ local App config: {}", app.config_path), "ok")];
    lines.extend(drawing.block(&format!("app_id: {}", file.app_id.as_deref().unwrap_or("None")), 2));
    lines.extend(drawing.block(&format!("name:   {}", file.name.as_deref().unwrap_or("(unknown)")), 2));
    lines.extend(drawing.block(&format!("slug:   {}", slug.unwrap_or("(unknown — install from GitHub App settings)")), 2));
    if let Some(installation) = &file.installation_id {
        lines.extend(drawing.block(&format!("installation_id: {installation}"), 2));
    }
    lines.push(String::new());
    lines.push(drawing.painted("Install on more accounts/orgs", "info") + "  · a GitHub App is per-account");
    lines.push(drawing.command_line(&install_url(slug), 2));
    lines.extend(drawing.block("no account picker there? the App is 'Only on this account' — set it to 'Any account' in App settings first:", 2));
    lines.push(drawing.command_line(&settings_url(slug, file.app_id.as_deref()), 2));
    lines
}
