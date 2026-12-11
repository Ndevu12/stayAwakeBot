//! Finds `require('vm').runInContext(` with any run of block comments before the module name, the
//! one sink form whose pattern, written as main writes it, takes time exponential in the number of
//! comments when the call does not finish. It gives the match main's `re` would give, found in
//! time that grows with the text: the comment loop is greedy and each comment's body lazy, so the
//! first way through is the one that takes the shortest next comment and goes as deep as it can,
//! and where a way through ends depends only on where it stands, so each place is worked out once.

use std::collections::HashMap;
use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError};

use crate::taint::text_places::{Compiled, compiled};

/// `require(` and the spaces after it.
static REQUIRE_CALL: Compiled = LazyLock::new(|| Pattern::ignoring_case(r"\brequire\s*\(\s*"));
/// The module name `vm` in quotes and the `.runInContext(` called on what it loads.
static VM_RUN: Compiled = LazyLock::new(|| Pattern::ignoring_case(r#"[\"']vm[\"']\s*\)\s*(?:\?\s*)?\.\s*runInContext\s*\("#));
static SPACES: Compiled = LazyLock::new(|| Pattern::new(r"\s*"));

/// The most characters one comment's body may hold.
const COMMENT_BODY_MAX: usize = 200;

/// Where a way through the comments ends, for each place after a comment and its spaces; empty for
/// a text with no `require(`.
pub(super) struct RequireVmRuns {
    ends: HashMap<usize, Option<usize>>,
}

/// Give the place after the spaces at a place. Takes the text and the place.
fn after_spaces(view: &str, at: usize) -> Result<usize, PatternError> {
    Ok(compiled(&SPACES)?.match_at(view, at)?.map_or(at, |spaces| spaces.end()))
}

impl RequireVmRuns {
    /// Work out, for every place after a comment and its spaces in a text, where the first way
    /// through from there ends, from the last place to the first. Takes the text. Returns the
    /// table, or why a search stopped.
    pub(super) fn new(view: &str) -> Result<RequireVmRuns, PatternError> {
        let mut runs = RequireVmRuns { ends: HashMap::new() };
        if !compiled(&REQUIRE_CALL)?.is_match(view)? {
            return Ok(runs);
        }
        let mut places = Vec::new();
        for (close, _) in view.match_indices("*/") {
            places.push(after_spaces(view, close + 2)?);
        }
        places.sort_unstable_by(|left, right| right.cmp(left));
        places.dedup();
        for place in places {
            let end = runs.end_from(view, place)?;
            runs.ends.insert(place, end);
        }
        Ok(runs)
    }

    /// Give where the first way through from a place ends: another comment, the shortest body
    /// first, then the module name and the call. Every place after it must be worked out already.
    /// Takes the text and the place. Returns the end of the match, or None.
    fn end_from(&self, view: &str, at: usize) -> Result<Option<usize>, PatternError> {
        if view[at..].starts_with("/*") {
            let mut close = at + 2;
            for _ in 0..=COMMENT_BODY_MAX {
                if view[close..].starts_with("*/")
                    && let Some(Some(end)) = self.ends.get(&after_spaces(view, close + 2)?)
                {
                    return Ok(Some(*end));
                }
                let Some(next) = view[close..].chars().next() else { break };
                close += next.len_utf8();
            }
        }
        Ok(compiled(&VM_RUN)?.match_at(view, at)?.map(|run| run.end()))
    }

    /// Find the first `require('vm').runInContext(` that starts at or after a place. Takes the
    /// text and the place. Returns its start and end, or None, or why a search stopped.
    pub(super) fn first_from(&self, view: &str, from: usize) -> Result<Option<(usize, usize)>, PatternError> {
        for call in compiled(&REQUIRE_CALL)?.matches_from(view, from) {
            let call = call?;
            let end = match self.ends.get(&call.end()) {
                Some(end) => *end,
                None => self.end_from(view, call.end())?,
            };
            if let Some(end) = end {
                return Ok(Some((call.start(), end)));
            }
        }
        Ok(None)
    }
}
