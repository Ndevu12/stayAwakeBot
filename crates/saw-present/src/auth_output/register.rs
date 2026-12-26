//! What `saw auth app register` prints: an App already registered, a new one being registered, and
//! the new App registered.

use saw_platform::network::github::app_settings::{install_url, settings_url};

use super::{joined, AppView, Drawing};

/// Say the App registered earlier is gone from GitHub and a new one is being registered.
pub fn app_gone(drawing: Drawing) -> String {
    joined(&drawing.marked("the previously registered StayAwakeBot App no longer exists on GitHub — registering a new one.", 0, "⚠ ", "warning"))
}

/// Write what register prints for an App already registered, given whether GitHub confirmed it.
pub fn already_registered(app: &AppView, confirmed: bool, drawing: Drawing) -> String {
    let file = app.file.clone().unwrap_or_default();
    let slug = file.slug.as_deref();
    let label = file.name.clone().or(file.slug.clone()).unwrap_or_else(|| format!("app_id={}", file.app_id.as_deref().unwrap_or("None")));
    let suffix = match (slug, &file.name) {
        (Some(slug), Some(_)) => format!(" ({slug})"),
        _ => String::new(),
    };
    let settings = settings_url(slug, file.app_id.as_deref());
    let mut lines = vec![drawing.painted(&format!("✓ a StayAwakeBot App is already registered on GitHub: {label}{suffix}"), "ok")];
    if !confirmed {
        lines.extend(drawing.block("couldn't confirm it still exists on GitHub (offline, rate-limited, or a key/clock issue) — so not creating a duplicate; use --replace to force a new App.", 2));
    }
    lines.extend(drawing.marked(&app.config_path, 2, "config: ", "info"));
    lines.push(String::new());
    lines.extend(drawing.block("This is the App REGISTRATION — it stays even after you uninstall the App (uninstalling only removes an installation, not the registration).", 0));
    lines.push(String::new());
    lines.push(drawing.painted("What you probably want", "info"));
    lines.extend(drawing.marked("run it on another account/org — install this SAME App there (a GitHub App is per-account, so each org needs its own installation):", 2, "• ", ""));
    lines.push(drawing.command_line(&install_url(slug), 6));
    lines.extend(drawing.block("no account picker there? the App is 'Only on this account' — set it to 'Any account' first:", 4));
    lines.push(drawing.command_line(&settings, 6));
    lines.extend(drawing.marked("start over — delete the registration (Advanced → Delete GitHub App), then register again:", 2, "• ", ""));
    lines.push(drawing.command_line(&settings, 6));
    lines.extend(drawing.marked("replace it now with a brand-new App:", 2, "• ", ""));
    lines.push(drawing.command_line("saw auth app register --replace", 6));
    joined(&lines)
}

/// Say a new App is being registered and what the browser will ask for.
pub fn registering(drawing: Drawing, opens_a_browser: bool) -> String {
    let mut lines = vec![drawing.painted("Registering a StayAwakeBot GitHub App", "info")];
    let how = if opens_a_browser { "a browser will open" } else { "open each address below in a browser" };
    lines.extend(drawing.block(&format!("{how}: create App → install on your account/org → return here"), 2));
    joined(&lines)
}

/// Say why registering stopped.
pub fn registration_stopped(why: &str, drawing: Drawing) -> String {
    drawing.painted(&format!("✗ {why}"), "warning")
}

/// The new App's fields the report shows: its id, slug, installation, install address and file.
#[derive(Debug, Clone, Default)]
pub struct NewApp {
    pub id: String,
    pub slug: String,
    pub installation_id: Option<String>,
    pub install_url: String,
    pub config_path: String,
}

/// Write what register prints once a new App is registered.
pub fn registered(app: &NewApp, drawing: Drawing) -> String {
    let mut lines = vec![drawing.painted(&format!("✓ registered App id={} slug={}", app.id, app.slug), "ok")];
    lines.extend(drawing.block(&format!("saw signs in as this App from {}, which only you can read", app.config_path), 2));
    match &app.installation_id {
        Some(installation_id) => lines.extend(drawing.marked(&format!("installed (installation_id={installation_id})"), 2, "✓ ", "ok")),
        None => {
            lines.extend(drawing.marked("App registered but install was not completed in this session — finish it:", 2, "⚠ ", "warning"));
            lines.push(drawing.command_line(&app.install_url, 6));
        }
    }
    lines.push(String::new());
    lines.push(drawing.painted("next", "info") + "  · confirm open_guard_pr is allowed");
    lines.push(drawing.command_line("saw auth status", 2));
    lines.extend(drawing.block("this App is yours, and you manage it on GitHub.", 2));
    joined(&lines)
}
