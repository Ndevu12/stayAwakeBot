//! Sends a finished scan's alerts: one labelled GitHub issue per infected target, closed once the
//! target scans clean, and a Slack summary of the infected and the suspicious targets.

mod issue_body;
mod issues;
mod slack;

use std::fmt;
use std::io::{self, Write};

use saw_model::scan_report::ScanReport;
use saw_platform::network::Fetch;
use saw_utils::local_time::{Now, iso_text};

pub use issue_body::issue_body;
pub use issues::issue_title;

/// The label each alert issue carries.
pub const ISSUE_LABEL: &str = "stayawakebot-security";

/// Where a run's alerts go, and the moment they name.
#[derive(Clone, PartialEq, Eq)]
pub struct AlertSettings {
    /// The token each GitHub call carries.
    pub token: Option<String>,
    /// The owner and name of the repository the issues go to.
    pub repository: Option<(String, String)>,
    /// The Slack webhook the summaries go to.
    pub slack_webhook: Option<String>,
    /// The moment the alerts are sent.
    pub now: Now,
}

impl fmt::Debug for AlertSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AlertSettings")
            .field("token", &self.token.as_ref().map(|_| "set"))
            .field("repository", &self.repository)
            .field("slack_webhook", &self.slack_webhook.as_ref().map(|_| "set"))
            .field("now", &self.now)
            .finish()
    }
}

/// A run's alerts: their settings and the transport each request goes through.
#[derive(Clone, Copy)]
pub struct Alerting<'a> {
    /// Where the alerts go.
    pub settings: &'a AlertSettings,
    /// Sends one request.
    pub fetch: Fetch<'a>,
}

impl fmt::Debug for Alerting<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Alerting").field("settings", self.settings).finish_non_exhaustive()
    }
}

/// Send a report's alerts, the GitHub issues and then the Slack summary. Their notes go to standard
/// output, a refused GitHub call to standard error.
pub fn send_alerts(report: &ScanReport, alerting: &Alerting<'_>, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<()> {
    let stamp = utc_stamp(&alerting.settings.now);
    issues::sync_issues(report, alerting, &stamp, out, err)?;
    slack::post_summaries(report, alerting, &stamp, out)
}

/// Write a moment in UTC to the minute, as `2026-12-15 12:00 UTC`.
pub fn utc_stamp(now: &Now) -> String {
    let iso = iso_text(&Now { local_offset_seconds: 0, ..*now });
    format!("{} {} UTC", &iso[..10], &iso[11..16])
}
