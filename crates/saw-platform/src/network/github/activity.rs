//! Reads a GitHub repository's activity list, every page, each event kept as GitHub wrote it.

use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;

use super::{API, Fetch, ReadCause, ReadFailure, api_request, quoted_path, refused};

/// The most pages one activity list is read across.
const MOST_PAGES: usize = 10_000;

/// Gives a repository's activity events, newest first, from every page GitHub links to the next.
pub fn repository_activity(fetch: Fetch<'_>, slug: &str, token: Option<&str>) -> Result<Vec<Value>, ReadFailure> {
    let mut events = Vec::new();
    let mut path = format!("/repos/{}/activity?per_page=100", quoted_path(slug));
    for _ in 0..MOST_PAGES {
        let (page, next) = activity_page(fetch, &path, token)?;
        events.extend(page);
        match next {
            Some(next) => path = next,
            None => return Ok(events),
        }
    }
    Err(ReadFailure::new(ReadCause::HttpError, "GitHub's activity list did not end"))
}

/// Gives one page's events and the API path of the page GitHub links as next.
fn activity_page(fetch: Fetch<'_>, path: &str, token: Option<&str>) -> Result<(Vec<Value>, Option<String>), ReadFailure> {
    let answer = fetch(&api_request(path, token)).map_err(|error| ReadFailure::new(ReadCause::Network, &error.to_string()))?;
    if !(200..300).contains(&answer.status) {
        return Err(refused(&answer));
    }
    let text = std::str::from_utf8(&answer.body).map_err(|error| ReadFailure::new(ReadCause::Network, &error.to_string()))?;
    let value = loads(text).map_err(|error| ReadFailure::new(ReadCause::Network, &error.to_string()))?;
    let events = value.as_list().ok_or_else(|| ReadFailure::new(ReadCause::HttpError, "GitHub did not return a list of activity events"))?;
    let next = match answer.header("link").and_then(next_link) {
        Some(link) => Some(link.strip_prefix(API).filter(|rest| rest.starts_with('/')).map(String::from).ok_or_else(|| ReadFailure::new(ReadCause::HttpError, "GitHub linked a next page outside its API"))?),
        None => None,
    };
    Ok((events.iter().collect(), next))
}

/// Gives the address a `Link` header names as `rel="next"`.
fn next_link(header: &str) -> Option<&str> {
    header.split(',').find_map(|part| {
        let (address, params) = part.trim().split_once(';')?;
        params.split(';').any(|param| param.trim() == "rel=\"next\"").then(|| address.trim().trim_start_matches('<').trim_end_matches('>'))
    })
}
