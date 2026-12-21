//! Builds the App manifest saw asks GitHub to register, the page that posts it and the pages the
//! callback answers with, and sends the conversion request.

use std::time::Duration;

use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::json::value_writing::dumps;

use super::{api_call, quoted_path, Fetch};
use crate::network::Request;

pub const DEFAULT_APP_NAME: &str = "StayAwakeBot";
const MANIFEST_URL: &str = "https://github.com/Ndevu12/stayAwakeBot";
const MANIFEST_DESCRIPTION: &str = "Operator-managed GitHub App for the StayAwakeBot (`saw`) CLI — detect, report, and remediate supply-chain worms on the repos you choose. Credentials stay on your machine; you own the App registration.";
const DEFAULT_PERMISSIONS: [(&str, &str); 5] =
    [("metadata", "read"), ("contents", "write"), ("pull_requests", "write"), ("workflows", "write"), ("issues", "write")];
const CONVERSION_LIMIT: Duration = Duration::from_secs(30);

/// Build the manifest for GitHub's new-app form: an App with no webhook, installable on any account.
pub fn build_manifest(redirect_url: &str, setup_url: &str, name: &str) -> Value {
    let text = Value::plain_text;
    let permissions = DEFAULT_PERMISSIONS.iter().map(|(scope, level)| (text(scope), text(level))).collect();
    Value::map(vec![
        (text("name"), text(name)),
        (text("url"), text(MANIFEST_URL)),
        (text("description"), text(MANIFEST_DESCRIPTION)),
        (text("redirect_url"), text(redirect_url)),
        (text("callback_urls"), Value::list(vec![text(redirect_url)])),
        (text("setup_url"), text(setup_url)),
        (text("public"), Value::Bool(true)),
        (text("default_permissions"), Value::map(permissions)),
        (text("default_events"), Value::list(Vec::new())),
    ])
}

/// Write the page that posts the manifest to GitHub's new-app address on its own.
pub fn start_page(manifest: &Value, new_app_url: &str) -> String {
    let manifest_json = dumps(manifest).unwrap_or_default();
    format!(
        "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>Register StayAwakeBot</title></head>\n<body>\n  <p>Continuing to GitHub to create your StayAwakeBot App…</p>\n  <form id=\"f\" action=\"{}\" method=\"post\">\n    <input type=\"hidden\" name=\"manifest\" value=\"{}\">\n    <button type=\"submit\">Create GitHub App</button>\n  </form>\n  <script>document.getElementById(\"f\").submit();</script>\n</body></html>\n",
        escaped(new_app_url),
        escaped(&manifest_json)
    )
}

/// Write a short page with a title and one paragraph.
pub fn titled_page(title: &str, body: &str) -> Vec<u8> {
    format!("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>{title}</title></head><body><h2>{title}</h2><p>{body}</p></body></html>").into_bytes()
}

/// Escape text for an HTML attribute.
fn escaped(text: &str) -> String {
    text.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Build the request that trades GitHub's one-time code for the new App's id and key.
pub fn conversion_request(code: &str) -> Request {
    let mut request = api_call("POST", &format!("/app-manifests/{}/conversions", quoted_path(code)), None);
    request.headers.insert(1, ("Content-Type".to_string(), "application/json".to_string()));
    request.body = Some(b"{}".to_vec());
    request.timeout = CONVERSION_LIMIT;
    request
}

/// Trade GitHub's one-time code for the new App: its id, key, slug and name, or why it failed.
pub fn exchange_manifest_code(fetch: Fetch<'_>, code: &str) -> Result<Value, String> {
    let answer = fetch(&conversion_request(code)).map_err(|error| format!("registration failed: {error}"))?;
    if !(200..300).contains(&answer.status) {
        return Err(format!("manifest conversion failed ({}): {}", answer.status, String::from_utf8_lossy(&answer.body)));
    }
    let text = std::str::from_utf8(&answer.body).map_err(|error| format!("registration failed: {error}"))?;
    loads(text).map_err(|error| format!("registration failed: {error}"))
}
