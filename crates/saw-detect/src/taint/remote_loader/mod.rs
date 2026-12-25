//! Finds a remote loader: an address decoded from the environment is fetched, and what the fetch
//! returns is run as code.

mod patterns;

use saw_utils::patterns::{Pattern, PatternError, compiled, escape};

use patterns::{ANCHOR, AWAITED, BINDING, DECODE_CALL, DESTRUCTURED_NAME, ENV_DECODE, ENV_DECODE_CALL, ENV_DESTRUCTURED, ENV_VALUE_TO_VAR, NAME_END, THEN_HANDLER, callee, data_module_of, run_of};
use super::flow::{DECODE, MAX_DECODE_VARS};
use super::rebinding::{name_rebound, scope_closed};
use super::scrub::scrubbed;
use super::text_places::{after_chars, before_chars, same_place};

const FETCHED_AND_RUN: &str = "an address decoded from the environment is fetched and what it returns is run as code";
/// How far, in characters, a value is followed to the next place it reaches.
const HOP_WINDOW: usize = 1500;
/// How far, in characters, a run or binding is looked for before a decode made in place.
const LEAD_WINDOW: usize = 400;
/// How far, in characters, a promise chain is read past the call that starts it.
const CHAIN_WINDOW: usize = 400;

/// Find a remote loader in source and say why it is one.
pub fn detect_remote_loader(source: &str) -> Result<Option<&'static str>, PatternError> {
    if !compiled(&ANCHOR)?.is_match(source)? || !compiled(&DECODE_CALL)?.is_match(source)? {
        return Ok(None);
    }
    let view = scrubbed(source, true);
    let kept = scrubbed(source, false);
    let chain = Chain { view: &view, kept: &kept, callee: callee(&kept)? };
    let fetched_in_place = [chain.callee.as_str(), &ENV_DECODE].concat();
    for decode in compiled(&ENV_DECODE_CALL)?.matches_from(&view, 0).take(MAX_DECODE_VARS) {
        if chain.fetch_runs(&fetched_in_place, before_chars(&view, decode?.start(), LEAD_WINDOW), None)? {
            return Ok(Some(FETCHED_AND_RUN));
        }
    }
    for (address, from) in chain.decoded_addresses()? {
        let escaped = escape(&address);
        if chain.fetch_runs(&[chain.callee.as_str(), &escaped, NAME_END].concat(), from, Some(&escaped))? {
            return Ok(Some(FETCHED_AND_RUN));
        }
    }
    Ok(None)
}

/// The two views of one source and the calls that fetch in it.
struct Chain<'a> {
    view: &'a str,
    kept: &'a str,
    callee: String,
}

impl Chain<'_> {
    /// Name each variable a decode of an environment value is bound to, with where the binding ends.
    fn decoded_addresses(&self) -> Result<Vec<(String, usize)>, PatternError> {
        let mut decoded = Vec::new();
        let env_decode = Pattern::new(&[BINDING, &ENV_DECODE].concat())?;
        for found in env_decode.matches_from(self.view, 0).take(MAX_DECODE_VARS) {
            let found = found?;
            decoded.push((found.group(1).unwrap_or_default().to_string(), found.end()));
        }
        for (value, from) in self.environment_values()? {
            let escaped = escape(&value);
            let decode = Pattern::new(&[BINDING, DECODE.as_str(), r"\s*", &escaped, NAME_END].concat())?;
            for found in decode.matches_from(self.window(from), 0).take(MAX_DECODE_VARS) {
                let found = found?;
                if self.in_scope(from, from + found.start(), &escaped)? {
                    decoded.push((found.group(1).unwrap_or_default().to_string(), from + found.end()));
                }
            }
        }
        Ok(decoded)
    }

    /// Name each variable an environment value is bound to, directly or destructured, with where.
    fn environment_values(&self) -> Result<Vec<(String, usize)>, PatternError> {
        let mut values = Vec::new();
        for found in compiled(&ENV_VALUE_TO_VAR)?.matches_from(self.view, 0).take(MAX_DECODE_VARS) {
            let found = found?;
            values.push((found.group(1).unwrap_or_default().to_string(), found.end()));
        }
        for found in compiled(&ENV_DESTRUCTURED)?.matches_from(self.view, 0).take(MAX_DECODE_VARS) {
            let found = found?;
            for name in compiled(&DESTRUCTURED_NAME)?.matches_from(found.group(1).unwrap_or_default(), 0) {
                values.push((name?.group(1).unwrap_or_default().to_string(), found.end()));
            }
        }
        Ok(values)
    }

    /// Tell whether what a network call past a place returns is run, directly, through a handler or a name.
    fn fetch_runs(&self, fetched: &str, from: usize, address: Option<&str>) -> Result<bool, PatternError> {
        let reach = if address.is_some() { HOP_WINDOW } else { LEAD_WINDOW + HOP_WINDOW };
        let window = &self.view[from..after_chars(self.view, from, reach)];
        let reachable = |at: usize| address.map_or(Ok(true), |name| self.in_scope(from, from + at, name));
        for run in run_of(fetched)?.matches_from(window, 0) {
            if reachable(run?.start())? {
                return Ok(true);
            }
        }
        for site in Pattern::new(fetched)?.matches_from(window, 0) {
            let site = site?;
            if reachable(site.start())? && self.handler_runs(from + site.end())? {
                return Ok(true);
            }
        }
        let bound = Pattern::new(&[BINDING, AWAITED, fetched].concat())?;
        let destructured = Pattern::new(&[r"(?:const|let|var)\s*\{\s*(data|body)\s*\}\s*=\s*", AWAITED, fetched].concat())?;
        for found in bound.matches_from(window, 0).chain(destructured.matches_from(window, 0)) {
            let found = found?;
            let name = found.group(1).unwrap_or_default();
            if reachable(found.start())? && self.response_runs(name, from + found.end())? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Tell whether a promise chain starting at a place runs what it is handed.
    fn handler_runs(&self, from: usize) -> Result<bool, PatternError> {
        let window = &self.view[from..after_chars(self.view, from, CHAIN_WINDOW)];
        let statement = &window[..window.find(';').unwrap_or(window.len())];
        for handler in compiled(&THEN_HANDLER)?.matches_from(statement, 0) {
            let handler = handler?;
            if handler.group(3).is_some() {
                return Ok(true);
            }
            let handed = handler.group(1).or(handler.group(2)).unwrap_or_default();
            if self.runs(handed, from + handler.end())? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Tell whether a response bound to a name is run in scope, itself or through its body.
    fn response_runs(&self, response: &str, from: usize) -> Result<bool, PatternError> {
        if self.runs(response, from)? {
            return Ok(true);
        }
        let escaped = escape(response);
        let body = Pattern::new(&[BINDING, AWAITED, &escaped, r"\s*\.\s*(?:text|json|buffer|arrayBuffer|data|body)", NAME_END].concat())?;
        for found in body.matches_from(self.window(from), 0) {
            let found = found?;
            if self.in_scope(from, from + found.start(), &escaped)? && self.runs(found.group(1).unwrap_or_default(), from + found.end())? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Tell whether a value bound to a name is run or imported in a module.
    fn runs(&self, value: &str, from: usize) -> Result<bool, PatternError> {
        let escaped = escape(value);
        for run in run_of(&[escaped.as_str(), NAME_END].concat())?.matches_from(self.window(from), 0) {
            if self.in_scope(from, from + run?.start(), &escaped)? {
                return Ok(true);
            }
        }
        let kept_from = same_place(self.view, from, self.kept);
        let kept_window = &self.kept[kept_from..after_chars(self.kept, kept_from, HOP_WINDOW)];
        for import in data_module_of(&escaped)?.matches_from(kept_window, 0) {
            let at = same_place(self.kept, kept_from + import?.start(), self.view);
            if self.in_scope(from, at, &escaped)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn window(&self, from: usize) -> &str {
        &self.view[from..after_chars(self.view, from, HOP_WINDOW)]
    }

    /// Tell whether a name keeps its value between two places: not bound again, its block not closed.
    fn in_scope(&self, from: usize, to: usize, escaped: &str) -> Result<bool, PatternError> {
        let gap = &self.view[from..to];
        Ok(!name_rebound(gap, escaped)? && !scope_closed(gap))
    }
}
