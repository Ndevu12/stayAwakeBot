//! Posts the Slack summaries of a scan: one for the infected targets, a softer one for the
//! suspicious targets.

use std::io::{self, Write};

use saw_model::scan_report::{ScanReport, ScanResult};
use saw_platform::network::slack;
use saw_utils::data_value::Value;

use super::Alerting;

const SENDER: &str = "StayAwakeBot Security Sentinel";
const LISTED_TARGETS: usize = 20;

/// Post the infected and the suspicious summaries a report calls for to the webhook, when one is
/// set. A refused post is named on standard output.
pub(super) fn post_summaries(report: &ScanReport, alerting: &Alerting<'_>, stamp: &str, out: &mut dyn Write) -> io::Result<()> {
    let Some(webhook) = alerting.settings.slack_webhook.as_deref() else { return Ok(()) };
    let infected: Vec<&ScanResult> = report.results.iter().filter(|result| result.infected()).collect();
    let suspicious: Vec<&ScanResult> = report.results.iter().filter(|result| result.suspicious()).collect();
    if !infected.is_empty() {
        let title = format!("\u{26a0}\u{fe0f} Worm indicators in {} repo(s)", infected.len());
        let listed = listed(&infected, |result| {
            let max_severity = result.max_severity().map_or("None", |severity| severity.name());
            format!("{} findings ({max_severity})", result.findings.len())
        });
        posted(alerting, webhook, &message("#ff0000", &title, &listed, stamp), out)?;
    }
    if !suspicious.is_empty() {
        let title = format!("\u{1f7e1} {} repo(s) with items to review (not confirmed)", suspicious.len());
        let listed = listed(&suspicious, |result| format!("{} heuristic finding(s)", result.findings.len()));
        posted(alerting, webhook, &message("#dbab09", &title, &listed, stamp), out)?;
    }
    Ok(())
}

/// List the first targets, one bullet each, with what a target's line says after its name.
fn listed(results: &[&ScanResult], said: impl Fn(&ScanResult) -> String) -> String {
    let lines: Vec<String> = results.iter().take(LISTED_TARGETS).map(|result| format!("\u{2022} {} \u{2014} {}", result.target.as_replaced_str(), said(result))).collect();
    lines.join("\n")
}

/// Build one summary message: its colour, title, text and the footer with the stamp.
fn message(colour: &str, title: &str, text: &str, stamp: &str) -> Value {
    let attachment = Value::map(vec![
        (Value::plain_text("color"), Value::plain_text(colour)),
        (Value::plain_text("title"), Value::plain_text(title)),
        (Value::plain_text("text"), Value::plain_text(text)),
        (Value::plain_text("footer"), Value::plain_text(&format!("{SENDER} | {stamp}"))),
    ]);
    Value::map(vec![(Value::plain_text("text"), Value::plain_text(SENDER)), (Value::plain_text("attachments"), Value::list(vec![attachment]))])
}

/// Post one message, naming a refused post on standard output.
fn posted(alerting: &Alerting<'_>, webhook: &str, message: &Value, out: &mut dyn Write) -> io::Result<()> {
    match slack::post(alerting.fetch, webhook, message) {
        Ok(_) => Ok(()),
        Err(why) => writeln!(out, "Slack send failed: {why}"),
    }
}
