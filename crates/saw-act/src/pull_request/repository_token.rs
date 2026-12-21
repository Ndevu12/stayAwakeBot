//! Picks the token a sweep acts on one repository with: the App installation that owns it, else
//! the GitHub CLI's sign-in, else the sign-in found once for the whole run.

/// The source name of a sign-in minted by the GitHub App.
const GITHUB_APP: &str = "github-app";

/// Give the token to act on a repository with, and why none can reach it. An App sign-in mints the
/// token of the installation owning the repository, then falls back to the GitHub CLI's.
pub fn token_for_repository(
    token: Option<&str>,
    source: Option<&str>,
    repo_slug: Option<&str>,
    mint_for: &dyn Fn(&str) -> Result<Option<String>, String>,
    gh_fallback: &dyn Fn() -> Option<String>,
) -> (Option<String>, Option<String>) {
    let Some(slug) = repo_slug.filter(|slug| source == Some(GITHUB_APP) && slug.contains('/')) else {
        return (token.map(str::to_string), None);
    };
    let guidance = match mint_for(slug) {
        Ok(Some(minted)) if !minted.is_empty() => return (Some(minted), None),
        Ok(_) => None,
        Err(why) => Some(why),
    };
    if let Some(fallback) = gh_fallback().filter(|fallback| !fallback.is_empty()) {
        return (Some(fallback), None);
    }
    (None, Some(guidance.unwrap_or_else(|| format!("no GitHub sign-in can reach {slug}"))))
}
