//! Opens one labelled GitHub issue per infected target, and closes a target's open issue once it
//! scans clean.

use std::collections::BTreeMap;
use std::io::{self, Write};

use saw_model::scan_report::{ScanReport, ScanResult};
use saw_platform::network::github::{failure_line, issues};
use saw_utils::data_value::Value;
use saw_utils::text_forms::float_text;

use super::issue_body::issue_body;
use super::{Alerting, ISSUE_LABEL};

/// Name the issue a target's alert opens.
pub fn issue_title(target: &str) -> String {
    format!("[SECURITY] worm indicators in {target}")
}

/// Open an issue for each infected target that has none open, close the open issue of each clean
/// target, and print the counts. Without a token and a repository, print the counts alone.
pub(super) fn sync_issues(report: &ScanReport, alerting: &Alerting<'_>, stamp: &str, out: &mut dyn Write, err: &mut dyn Write) -> io::Result<()> {
    let infected: Vec<&ScanResult> = report.results.iter().filter(|result| result.infected()).collect();
    let suspicious = report.results.iter().filter(|result| result.suspicious()).count();
    let clean: Vec<&ScanResult> = report.results.iter().filter(|result| !result.infected() && !result.suspicious() && !result.has_error()).collect();
    let settings = alerting.settings;
    let (Some(token), Some((owner, name))) = (settings.token.as_deref(), settings.repository.as_ref()) else {
        let infected = infected.len();
        return writeln!(out, "Security alerts: {infected} infected, {suspicious} suspicious (no token/repo \u{2014} skipped GitHub issues).");
    };
    let fetch = alerting.fetch;
    let found = issues::search_open_issues(fetch, owner, name, ISSUE_LABEL, Some(token));
    let open = open_by_title(&said(found, err)?.unwrap_or(Value::Null));
    for result in &infected {
        let title = issue_title(&result.target.as_replaced_str());
        if !open.contains_key(&title) {
            said(issues::open_issue(fetch, owner, name, &title, &issue_body(result, stamp), &[ISSUE_LABEL], Some(token)), err)?;
        }
    }
    for result in &clean {
        if let Some(number) = open.get(&issue_title(&result.target.as_replaced_str())).and_then(number_text) {
            said(issues::close_issue(fetch, owner, name, &number, Some(token)), err)?;
        }
    }
    writeln!(out, "Security alerts processed: {} infected, {suspicious} suspicious, {} clean.", infected.len(), clean.len())
}

/// Print a refused call's failure on standard error. Gives the answer, none for a refused call.
fn said(answer: Result<Value, saw_platform::network::github::ReadFailure>, err: &mut dyn Write) -> io::Result<Option<Value>> {
    match answer {
        Ok(value) => Ok(Some(value)),
        Err(failure) => writeln!(err, "{}", failure_line(&failure)).map(|()| None),
    }
}

/// Key a search's open issues by title, a later issue of the same title replacing an earlier one.
fn open_by_title(search: &Value) -> BTreeMap<String, Value> {
    let items = search.as_map().filter(|entries| !entries.is_empty()).and_then(|_| search.get("items"));
    let Some(Value::List(items)) = items else { return BTreeMap::new() };
    items.iter().filter_map(|item| Some((item.get("title")?.as_text()?.to_string(), item))).collect()
}

/// Write the number in an issue's address, none for an issue that names none.
fn number_text(issue: &Value) -> Option<String> {
    match issue.get("number")? {
        Value::Integer(number) => Some(number.to_string()),
        Value::Float(number) => Some(float_text(number)),
        Value::Bool(flag) => Some(if flag { "True" } else { "False" }.to_string()),
        Value::Text(text) => Some(text),
        _ => None,
    }
}
