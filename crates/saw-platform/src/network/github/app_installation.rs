//! Mints a GitHub App installation token as main does, from the App's id and private key in the
//! environment or in the file `saw auth app register` writes.

use std::io::Write;
use std::path::Path;

use saw_utils::characters::is_space;
use saw_utils::data_value::Value;
use saw_utils::encodings::url_safe_base64::encode_url_safe_unpadded;
use saw_utils::encodings::utf8::decode_error_text;
use saw_utils::json::quoting::quoted;
use saw_utils::json::reading::loads;

use super::{failure_line, send, Fetch};
use crate::env::Environment;
use crate::sandbox::stores::Stores;
use crate::sandbox::write::{make_folder, write_with, AtALink, Mode};

pub const APP_ID_VARIABLE: &str = "GH_APP_ID";
pub const PRIVATE_KEY_VARIABLE: &str = "GH_APP_PRIVATE_KEY";
pub const PRIVATE_KEY_PATH_VARIABLE: &str = "GH_APP_PRIVATE_KEY_PATH";
pub const INSTALLATION_ID_VARIABLE: &str = "GH_APP_INSTALLATION_ID";
const CLOCK_SKEW_SECONDS: i64 = 60;
const JWT_LIFETIME_SECONDS: i64 = 540;
const OWNER_ONLY_FOLDER: u32 = 0o700;
const OWNER_ONLY_FILE: u32 = 0o600;

/// Signs a JWT's signing input with RS256.
pub trait Rs256Signer {
    /// Sign bytes with an RSA private key. Takes the key in PEM and the bytes. Returns the
    /// signature, or why the key cannot sign, worded as main words it.
    fn sign(&self, private_key_pem: &str, message: &[u8]) -> Result<Vec<u8>, String>;
}

/// Why an App that is set up gave no token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppFailure {
    /// The App's settings cannot be used: main's `GithubAppError`.
    Unavailable(String),
    /// Reading the App's settings failed in a way main does not expect.
    Unexpected(String),
}

/// What minting needs: the environment, the fetch, the signer, and the time now in whole seconds.
pub struct AppMinting<'a> {
    pub env: &'a Environment,
    pub fetch: Fetch<'a>,
    pub signer: &'a dyn Rs256Signer,
    pub now_seconds: i64,
}

/// Mint an installation token for the App set up on this machine, for work on no repository in
/// particular. Takes what minting needs and the list the failed API calls are reported to. Returns
/// the token, none when no App is set up, or why the App gave none.
pub fn installation_token(with: &AppMinting<'_>, reported: &mut Vec<String>) -> Result<Option<String>, AppFailure> {
    let (app_id, key) = (app_id(with.env)?, private_key(with.env)?);
    let (Some(app_id), Some(key)) = (app_id, key) else { return Ok(None) };
    let mut app_jwt = None;
    let mut installation_id = match raw_variable(with.env, INSTALLATION_ID_VARIABLE) {
        Some(given) => given,
        None => config_value(with.env, "installation_id")?.map(|id| id.display_text()).unwrap_or_default(),
    };
    if installation_id.is_empty() {
        let jwt = signed_jwt(with, &app_id, &key)?;
        installation_id = sole_installation(with, &jwt, reported)?.unwrap_or_default();
        app_jwt = Some(jwt);
    }
    if installation_id.is_empty() {
        return Err(AppFailure::Unavailable(format!(
            "set {INSTALLATION_ID_VARIABLE} (or re-run `saw auth app register` after installing the App on an account/org — zero or multiple installations found)."
        )));
    }
    let app_jwt = match app_jwt {
        Some(jwt) => jwt,
        None => signed_jwt(with, &app_id, &key)?,
    };
    let path = format!("/app/installations/{installation_id}/access_tokens");
    let answer = answered(send(with.fetch, "POST", &path, Some(&app_jwt)), reported);
    let token = answer.as_ref().filter(|answer| answer.as_map().is_some()).and_then(|answer| answer.get("token"));
    let Some(token) = token.filter(Value::is_truthy) else {
        return Err(AppFailure::Unavailable("could not mint an installation token (check the App ID, private key, and installation).".into()));
    };
    super::minted_permissions::record(&token.display_text(), answer.as_ref().and_then(|answer| answer.get("permissions")).as_ref());
    let expires_at = answer.and_then(|answer| answer.get("expires_at")).filter(Value::is_truthy);
    if let Some(expires_at) = expires_at.filter(|value| value.to_surrogate_text().is_none()) {
        return Err(AppFailure::Unexpected(no_attribute(&expires_at, "replace")));
    }
    Ok(Some(token.display_text()))
}

/// Keep the value of a call, reporting a failed one. Takes the call's result and the report list.
/// Returns the value, or none when the call failed.
fn answered(result: Result<Value, super::ReadFailure>, reported: &mut Vec<String>) -> Option<Value> {
    result.map_err(|failure| reported.push(failure_line(&failure))).ok()
}

/// Ask GitHub for the App's installations and take the only one. Takes what minting needs, the
/// App's JWT and the report list. Returns its id, or none when there is not exactly one.
fn sole_installation(with: &AppMinting<'_>, app_jwt: &str, reported: &mut Vec<String>) -> Result<Option<String>, AppFailure> {
    if let Some(given) = raw_variable(with.env, INSTALLATION_ID_VARIABLE) {
        return Ok(Some(given));
    }
    if let Some(configured) = config_value(with.env, "installation_id")? {
        return Ok(Some(configured.display_text()));
    }
    let answer = answered(send(with.fetch, "GET", "/app/installations?per_page=100", Some(app_jwt)), reported);
    let Some(only) = answer.as_ref().and_then(Value::as_list).filter(|items| items.len() == 1).and_then(|items| items.get(0)) else {
        return Ok(None);
    };
    if only.as_map().is_none() {
        return Err(AppFailure::Unexpected(no_attribute(&only, "get")));
    }
    Ok(only.get("id").filter(Value::is_truthy).map(|id| id.display_text()))
}

/// Sign the App's JWT, issued a minute ago and good for nine more. Takes what minting needs, the
/// App's id and its private key. Returns the JWT, or why the key cannot sign it.
pub(super) fn signed_jwt(with: &AppMinting<'_>, app_id: &str, key: &Value) -> Result<String, AppFailure> {
    let Some(pem) = key.as_text() else { return Err(AppFailure::Unexpected(no_attribute(key, "strip"))) };
    let header = r#"{"alg":"RS256","typ":"JWT"}"#;
    let payload = format!(
        r#"{{"iat":{},"exp":{},"iss":{}}}"#,
        with.now_seconds - CLOCK_SKEW_SECONDS,
        with.now_seconds + JWT_LIFETIME_SECONDS,
        quoted(app_id, true)
    );
    let signing_input = format!("{}.{}", encode_url_safe_unpadded(header.as_bytes()), encode_url_safe_unpadded(payload.as_bytes()));
    let signature = with.signer.sign(pem, signing_input.as_bytes()).map_err(|why| AppFailure::Unavailable(format!("GitHub App auth: {why}.")))?;
    Ok(format!("{signing_input}.{}", encode_url_safe_unpadded(&signature)))
}

/// Find the App's id: the variable, else the App's file. Takes the environment. Returns the id,
/// none when neither holds one, or why the file could not be read.
pub(super) fn app_id(env: &Environment) -> Result<Option<String>, AppFailure> {
    if let Some(given) = raw_variable(env, APP_ID_VARIABLE) {
        return Ok(Some(given));
    }
    Ok(config_value(env, "app_id")?.filter(Value::is_truthy).map(|id| id.display_text()))
}

/// Find the App's private key: the variable that holds it, the file a variable names, else the
/// App's file. Takes the environment. Returns the key, none for no key or an unreadable named
/// file, or why a file is not UTF-8 text.
pub(super) fn private_key(env: &Environment) -> Result<Option<Value>, AppFailure> {
    if let Some(pem) = raw_variable(env, PRIVATE_KEY_VARIABLE).filter(|pem| !pem.trim_matches(is_space).is_empty()) {
        return Ok(Some(Value::Text(pem)));
    }
    if let Some(path) = env.os_value(PRIVATE_KEY_PATH_VARIABLE).filter(|path| !path.is_empty()) {
        let Ok(bytes) = std::fs::read(Path::new(path)) else { return Ok(None) };
        let text = utf8_text(&bytes)?;
        return Ok((!text.is_empty()).then(|| Value::Text(universal_newlines(&text))));
    }
    Ok(config_value(env, "private_key_pem")?.filter(Value::is_truthy))
}

/// Read a variable as main's `os.environ.get` does, untrimmed. Takes the environment and the name.
/// Returns the value, or none for an unset or empty one.
fn raw_variable(env: &Environment, name: &str) -> Option<String> {
    env.os_value(name).filter(|value| !value.is_empty()).map(|value| value.to_string_lossy().into_owned())
}

/// Read one field of the App's file. Takes the environment and the field. Returns its value, none
/// when the file or the field is missing, or why the file could not be read as text.
pub(super) fn config_value(env: &Environment, field: &str) -> Result<Option<Value>, AppFailure> {
    Ok(load_config(env)?.and_then(|config| config.get(field)).filter(Value::is_truthy))
}

/// Read the App's file, moving it from its earlier place first when only that one is there. Takes
/// the environment. Returns the file's fields, none for a missing or unusable file, or why it is
/// not UTF-8 text.
pub fn load_config(env: &Environment) -> Result<Option<Value>, AppFailure> {
    let stores = Stores::new(env);
    move_from_earlier_place(&stores.github_app_earlier(), &stores.github_app());
    read_config_file(&stores.github_app())
}

/// Move the App's file from its earlier place, owner-only from the moment it is written. Takes the
/// earlier place and the current one.
fn move_from_earlier_place(earlier: &Path, current: &Path) {
    if current.is_file() || !earlier.is_file() {
        return;
    }
    let Ok(bytes) = std::fs::read(earlier) else { return };
    let Some(folder) = current.parent() else { return };
    if make_folder(folder, Some(OWNER_ONLY_FOLDER)).is_err() {
        return;
    }
    if write_with(current, Mode::Set(OWNER_ONLY_FILE), AtALink::Replace, |file| file.write_all(&bytes)).is_ok() {
        let _ = std::fs::remove_file(earlier);
    }
}

/// Read one App file. Takes its path. Returns the fields of a file holding an App id and a private
/// key, none for any other file, or why it is not UTF-8 text.
fn read_config_file(path: &Path) -> Result<Option<Value>, AppFailure> {
    if !path.is_file() {
        return Ok(None);
    }
    let Ok(bytes) = std::fs::read(path) else { return Ok(None) };
    let text = utf8_text(&bytes)?;
    let Ok(data) = loads(&universal_newlines(&text)) else { return Ok(None) };
    let holds = |field: &str| data.get(field).is_some_and(|value| value.is_truthy());
    Ok((data.as_map().is_some() && holds("app_id") && holds("private_key_pem")).then_some(data))
}

/// Decode a file's bytes as main's `read_text(encoding="utf-8")` does. Takes the bytes. Returns the
/// text, or main's `UnicodeDecodeError` text.
fn utf8_text(bytes: &[u8]) -> Result<String, AppFailure> {
    if let Some(why) = decode_error_text(bytes) {
        return Err(AppFailure::Unexpected(why));
    }
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

/// Turn each `\r\n` and lone `\r` into `\n`, as Python's text mode reads them. Takes the text.
/// Returns it translated.
fn universal_newlines(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Word the `AttributeError` Python raises for a method a value's type lacks. Takes the value and the
/// method. Returns the text.
fn no_attribute(value: &Value, method: &str) -> String {
    let type_name = match value {
        Value::Null => "NoneType",
        Value::Bool(_) => "bool",
        Value::Integer(_) | Value::UnboundedInteger(_) => "int",
        Value::Float(_) => "float",
        Value::Text(_) | Value::TextWithSurrogates(_) => "str",
        Value::List(_) => "list",
        Value::Map(_) => "dict",
        _ => "object",
    };
    format!("'{type_name}' object has no attribute '{method}'")
}
