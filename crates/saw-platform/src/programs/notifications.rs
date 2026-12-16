//! Shows the operator a notification through the system's own notifier, where there is one.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::plain;

use super::{run, Invocation};
use crate::system_programs::{system_program, windows_system_root};

pub const APP_NAME: &str = "saw";
/// The most characters a notification's title or body keeps.
pub const TEXT_LIMIT: usize = 240;
const WAIT: Duration = Duration::from_secs(10);
const BUS_WAIT: Duration = Duration::from_secs(12);
const OSASCRIPT: &[&str] = &["/usr/bin/osascript"];
const BUSCTL: &[&str] = &["/usr/bin/busctl", "/bin/busctl"];
const TOAST: &str = "$n = New-Object System.Windows.Forms.NotifyIcon; $n.Icon = [System.Drawing.SystemIcons]::Information; $n.Visible = $true; $n.ShowBalloonTip(10000, $env:SAW_NOTIFY_TITLE, $env:SAW_NOTIFY_BODY, [System.Windows.Forms.ToolTipIcon]::Info); Start-Sleep -Seconds 2; $n.Dispose()";

/// What happened to one notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Sent,
    Unconfirmed,
    Failed,
    Unavailable,
}

impl Delivery {
    /// Return the delivery's name, as saw writes it.
    pub fn name(self) -> &'static str {
        match self {
            Delivery::Sent => "sent",
            Delivery::Unconfirmed => "unconfirmed",
            Delivery::Failed => "failed",
            Delivery::Unavailable => "unavailable",
        }
    }

    /// Tell whether the notification reached the system's notifier.
    pub fn delivered(self) -> bool {
        matches!(self, Delivery::Sent | Delivery::Unconfirmed)
    }
}

/// Shows a notification: the system's own notifier on this machine, a stand-in in tests.
pub trait Notifier {
    /// Show one notification, and say what happened to it.
    fn send(&self, title: &str, body: &str, urgent: bool) -> Delivery;
}

/// One run of a notifier program: the program, its arguments, its environment and its time limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifierRun {
    pub argv: Vec<String>,
    pub env: BTreeMap<OsString, OsString>,
    pub wait: Duration,
}

/// The notifier this machine offers, by the program it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemNotifier {
    AppleScript,
    SessionBus,
    WindowsShell,
    Nothing,
}

/// Choose the notifier for this operating system.
pub fn platform_notifier() -> SystemNotifier {
    match std::env::consts::OS {
        "macos" => SystemNotifier::AppleScript,
        "linux" => SystemNotifier::SessionBus,
        "windows" => SystemNotifier::WindowsShell,
        _ => SystemNotifier::Nothing,
    }
}

/// Make text safe to hand to a notifier: bounded, free of control characters, never starting with
/// an option dash.
pub fn cleaned(text: &str) -> String {
    let kept = plain(&SurrogateText::from(text), TEXT_LIMIT);
    let trimmed = kept.trim_start_matches(['-', ' ']);
    if trimmed.is_empty() { " ".to_string() } else { trimmed.to_string() }
}

/// Escape the markup a notification server may render, after cleaning the text.
fn escaped(text: &str) -> String {
    cleaned(text).replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// The run that shows a notification through AppleScript.
pub fn apple_script_run(binary: &str, title: &str, body: &str) -> NotifierRun {
    let argv = [binary, "-e", "on run argv", "-e", "display notification (item 1 of argv) with title (item 2 of argv)", "-e", "end run"]
        .iter()
        .map(|word| word.to_string())
        .chain([cleaned(body), cleaned(title)])
        .collect();
    NotifierRun { argv, env: BTreeMap::new(), wait: WAIT }
}

/// The run that shows a notification through the session bus's notification service.
pub fn session_bus_run(binary: &str, title: &str, body: &str, urgent: bool, bus: BTreeMap<OsString, OsString>) -> NotifierRun {
    let wait = format!("--timeout={}", WAIT.as_secs());
    let fixed = [binary, "--user", &wait, "--", "call", "org.freedesktop.Notifications", "/org/freedesktop/Notifications", "org.freedesktop.Notifications", "Notify", "susssasa{sv}i", APP_NAME, "0", ""];
    let mut argv: Vec<String> = fixed.iter().map(|word| word.to_string()).collect();
    argv.extend([escaped(title), escaped(body)]);
    argv.extend(["0", "1", "urgency", "y", if urgent { "2" } else { "1" }, if urgent { "0" } else { "-1" }].map(String::from));
    NotifierRun { argv, env: bus, wait: BUS_WAIT }
}

/// The run that shows a notification through the Windows shell.
pub fn windows_shell_run(binary: &str, title: &str, body: &str, system_root: &str) -> NotifierRun {
    let argv = [binary, "-NoProfile", "-NonInteractive", "-STA", "-Command"].iter().map(|word| word.to_string()).chain([format!("Add-Type -AssemblyName System.Windows.Forms; {TOAST}")]).collect();
    let env = BTreeMap::from([
        (OsString::from("SAW_NOTIFY_TITLE"), OsString::from(cleaned(title))),
        (OsString::from("SAW_NOTIFY_BODY"), OsString::from(cleaned(body))),
        (OsString::from("SystemRoot"), OsString::from(system_root)),
    ]);
    NotifierRun { argv, env, wait: WAIT }
}

impl SystemNotifier {
    /// Build the run that shows one notification, none where this machine has no notifier.
    pub fn run_for(self, title: &str, body: &str, urgent: bool) -> Option<NotifierRun> {
        let found = |candidates: &[&str]| system_program(candidates).map(|program| program.display().to_string());
        match self {
            SystemNotifier::AppleScript => Some(apple_script_run(&found(OSASCRIPT)?, title, body)),
            SystemNotifier::SessionBus => Some(session_bus_run(&found(BUSCTL)?, title, body, urgent, this_accounts_bus()?)),
            SystemNotifier::WindowsShell => {
                let root = windows_system_root();
                let shell = PathBuf::from(&root).join("System32").join("WindowsPowerShell").join("v1.0").join("powershell.exe");
                Some(windows_shell_run(&found(&[shell.to_str()?])?, title, body, &root))
            }
            SystemNotifier::Nothing => None,
        }
    }
}

#[cfg(unix)]
fn this_accounts_bus() -> Option<BTreeMap<OsString, OsString>> {
    crate::services::session_bus::session_bus_env_for(crate::account::user_id(), None)
}

#[cfg(not(unix))]
fn this_accounts_bus() -> Option<BTreeMap<OsString, OsString>> {
    None
}

impl Notifier for SystemNotifier {
    fn send(&self, title: &str, body: &str, urgent: bool) -> Delivery {
        let Some(planned) = self.run_for(title, body, urgent) else { return Delivery::Unavailable };
        let invocation = Invocation { program: PathBuf::from(&planned.argv[0]), args: planned.argv[1..].to_vec(), env: planned.env, timeout: planned.wait, ..Invocation::default() };
        match run(&invocation) {
            Ok(done) if done.code == Some(0) && *self == SystemNotifier::SessionBus => Delivery::Sent,
            Ok(done) if done.code == Some(0) => Delivery::Unconfirmed,
            _ => Delivery::Failed,
        }
    }
}
