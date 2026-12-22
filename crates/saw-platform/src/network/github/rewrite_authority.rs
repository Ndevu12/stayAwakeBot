//! Whether a GitHub credential may rewrite a repository's history, how many forks it has, and what
//! protects one of its branches, each never taking an unreadable answer for a "no".

use saw_utils::data_value::Value;

use super::{Fetch, ReadCause, quoted_path, read};

/// Whether an identity may rewrite a repository's history, and why: a refusal that is not
/// `conclusive` means the answer could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    pub permitted: bool,
    pub reason: String,
    pub detail: String,
    pub login: Option<String>,
    pub owner: Option<String>,
    pub conclusive: bool,
}

impl Authority {
    fn refused(reason: &str, detail: &str, conclusive: bool) -> Authority {
        Authority { permitted: false, reason: reason.into(), detail: detail.into(), login: None, owner: None, conclusive }
    }

    fn naming(self, login: &Option<String>, owner: &Option<String>) -> Authority {
        Authority { login: login.clone(), owner: owner.clone(), ..self }
    }
}

/// What protects a branch: protected at all, signatures required, force-push allowed, each None when unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protection {
    pub protected: Option<bool>,
    pub requires_signed_commits: Option<bool>,
    pub allows_force_push: Option<bool>,
    pub reason: String,
    pub detail: String,
}

impl Protection {
    fn unknown(reason: &str, detail: &str) -> Protection {
        Protection { protected: None, requires_signed_commits: None, allows_force_push: None, reason: reason.into(), detail: detail.into() }
    }
}

/// Whether the token's identity may rewrite `owner/name`, falling back to the operator's own session for a token that names no login.
pub fn may_rewrite(fetch: Fetch<'_>, slug: &str, token: Option<&str>, identity_fallback: Option<&str>) -> Authority {
    let assessed = assess(fetch, slug, token);
    if assessed.reason == "identity_unknown"
        && let Some(fallback) = identity_fallback.filter(|fallback| !fallback.is_empty() && Some(*fallback) != token)
    {
        let via_operator = assess(fetch, slug, Some(fallback));
        if via_operator.permitted {
            return via_operator;
        }
    }
    assessed
}

/// One credential's authority over `owner/name`, with no fallback.
fn assess(fetch: Fetch<'_>, slug: &str, token: Option<&str>) -> Authority {
    let Some(token) = token.filter(|token| !token.is_empty()) else {
        return Authority::refused("no_credential", "no GitHub credential is available", true);
    };
    let Some((owner, name)) = split_slug(slug) else {
        return Authority::refused("malformed_slug", "the repository slug is not 'owner/name'", true);
    };
    let repository = match read(fetch, &format!("/repos/{}/{}", segment(owner), segment(name)), Some(token)) {
        Ok(value) if value.as_map().is_some() => value,
        Ok(_) => return Authority::refused("unreadable_repo", "GitHub did not return a repository object", false),
        Err(failure) => {
            let (reason, detail) = failure_words(Some(failure.cause));
            return Authority::refused(reason, detail, false);
        }
    };
    let owner_login = repository.get("owner").and_then(|owner| login_of(&owner));
    let login = read(fetch, "/user", Some(token)).ok().and_then(|me| login_of(&me));
    if let (Some(login), Some(owner_login)) = (&login, &owner_login)
        && login.to_lowercase() == owner_login.to_lowercase()
    {
        return Authority { permitted: true, ..Authority::refused("owner", "the credential owns the repository", true) }.naming(&Some(login.clone()), &Some(owner_login.clone()));
    }
    let Some(permissions) = repository.get("permissions").filter(|permissions| permissions.as_map().is_some()) else {
        let detail = "GitHub returned no permissions for this credential, so admin could not be established";
        return Authority::refused("permissions_unknown", detail, false).naming(&login, &owner_login);
    };
    if permissions.get("admin") == Some(Value::Bool(true)) {
        return Authority { permitted: true, ..Authority::refused("admin", "the credential holds admin on the repository", true) }.naming(&login, &owner_login);
    }
    let owned = owner_login.as_deref().unwrap_or("the repository");
    let Some(who) = &login else {
        let detail = format!("the login behind this credential could not be read, so whether it owns {owned} was never established");
        return Authority::refused("identity_unknown", &detail, false).naming(&login, &owner_login);
    };
    if permissions.get("push") == Some(Value::Bool(true)) {
        let detail = "the credential can push but does not own the repository and has no admin — that is not authority to amend its history";
        return Authority::refused("push_without_admin", detail, true).naming(&login, &owner_login);
    }
    let detail = format!("the credential is {who}, which neither owns {owned} nor holds admin on it");
    Authority::refused("no_admin_permission", &detail, true).naming(&login, &owner_login)
}

/// How many forks `owner/name` has, None when that could not be read.
pub fn fork_count(fetch: Fetch<'_>, slug: &str, token: Option<&str>) -> Option<u64> {
    let token = token.filter(|token| !token.is_empty())?;
    let (owner, name) = split_slug(slug)?;
    let repository = read(fetch, &format!("/repos/{}/{}", segment(owner), segment(name)), Some(token)).ok()?;
    repository.as_map()?;
    match repository.get("forks_count") {
        Some(Value::Integer(forks)) => u64::try_from(forks).ok(),
        _ => None,
    }
}

/// What protects `branch` on `owner/name`, an unreadable rule read as unknown.
pub fn ref_protection(fetch: Fetch<'_>, slug: &str, branch: &str, token: Option<&str>) -> Protection {
    let Some((owner, name)) = split_slug(slug) else {
        return Protection::unknown("malformed_slug", "the repository slug is not 'owner/name'");
    };
    if branch.is_empty() || branch.trim() != branch {
        return Protection::unknown("malformed_branch", "the branch name is not usable");
    }
    let ref_path = format!("/repos/{}/{}/branches/{}", segment(owner), segment(name), quoted_path(branch));
    let branch_object = match read(fetch, &ref_path, token) {
        Ok(value) if value.as_map().is_some() => value,
        Ok(_) => return Protection::unknown("unreadable_branch", "GitHub did not return a branch object"),
        Err(failure) => {
            let (reason, detail) = failure_words(Some(failure.cause));
            return Protection::unknown(reason, detail);
        }
    };
    match branch_object.get("protected") {
        Some(Value::Bool(false)) => return Protection { protected: Some(false), ..Protection::unknown("not_protected", "the branch carries no classic branch protection") },
        Some(Value::Bool(true)) => {}
        _ => return Protection::unknown("protection_absent", "the branch object did not state whether it is protected"),
    }
    let rule = match read(fetch, &format!("{ref_path}/protection"), token) {
        Ok(rule) if rule.as_map().is_some() => rule,
        answer => {
            let why = answer.err().map_or("GitHub returned no rule object", |failure| failure_words(Some(failure.cause)).1);
            let detail = format!("the branch is protected but the rule could not be read: {why}");
            return Protection { protected: Some(true), ..Protection::unknown("rule_unreadable", &detail) };
        }
    };
    let locked = enabled(&rule, "lock_branch");
    let allows_force_push = if locked == Some(true) { Some(false) } else { enabled(&rule, "allow_force_pushes") };
    Protection {
        protected: Some(true),
        requires_signed_commits: enabled(&rule, "required_signatures"),
        allows_force_push,
        reason: "rule_read".into(),
        detail: "the branch is protected and its rule was read".into(),
    }
}

/// The `enabled` flag of one part of a protection rule, None when absent or oddly shaped.
fn enabled(rule: &Value, key: &str) -> Option<bool> {
    match rule.get(key)?.get("enabled")? {
        Value::Bool(on) => Some(on),
        _ => None,
    }
}

/// An account object's login, None when it has none.
pub(super) fn login_of(account: &Value) -> Option<String> {
    account.as_map()?;
    account.get("login")?.as_text().filter(|login| !login.is_empty()).map(str::to_string)
}

/// Split `owner/name`, None unless it is exactly two parts with no blank edges.
fn split_slug(slug: &str) -> Option<(&str, &str)> {
    let (owner, name) = slug.split_once('/')?;
    let usable = |part: &str| !part.is_empty() && part.trim() == part;
    (!name.contains('/') && usable(owner) && usable(name)).then_some((owner, name))
}

/// One path segment, with `/` escaped too.
pub(super) fn segment(text: &str) -> String {
    quoted_path(text).replace('/', "%2F")
}

/// The reason and sentence for a failed read, never the text GitHub sent.
fn failure_words(cause: Option<ReadCause>) -> (&'static str, &'static str) {
    match cause {
        Some(ReadCause::NotFound) => ("not_found", "GitHub returned 404 — the repository or ref is not visible to this credential"),
        Some(ReadCause::Unauthorized) => ("unauthorized", "GitHub rejected the credential (401)"),
        Some(ReadCause::Forbidden) => ("forbidden", "GitHub returned 403 — this credential may not read that"),
        Some(ReadCause::RateLimited) => ("rate_limited", "the GitHub API rate limit is exhausted"),
        Some(ReadCause::Network) => ("network_error", "the GitHub API could not be reached"),
        _ => ("api_error", "the GitHub API returned an unexpected status"),
    }
}
