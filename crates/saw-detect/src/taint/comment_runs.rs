//! Finds patterns written as main writes them with a run of block comments between a head and a
//! tail, `HEAD(?:/\*[\s\S]{0,200}?\*/\s*)*TAIL`, whose comment loop takes main's `re` time
//! exponential in the comments when the tail does not follow. It gives the match main's `re` gives,
//! in time that grows with the text: the loop is greedy and each comment's body lazy, so the first
//! way through takes the shortest next comment and goes as deep as it can, and where a way through
//! ends depends only on where it stands, so each place is worked out once.

use std::collections::HashMap;
use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::patterns::{Compiled, compiled};


static SPACES: Compiled = LazyLock::new(|| Pattern::new(r"\s*"));

/// The most characters one comment's body may hold.
const COMMENT_BODY_MAX: usize = 200;

/// A pattern of a head, a run of block comments and a tail. The head ends with the spaces before
/// the first comment, and no head starts inside another head's match.
pub(crate) struct CommentRun {
    pub head: &'static Compiled,
    pub tail: &'static Compiled,
}

/// Where a way through the comments of one text ends, for each place after a comment and its
/// spaces; empty for a text the head never matches.
pub(crate) struct CommentRunWalk<'r, 'v> {
    run: &'r CommentRun,
    view: &'v str,
    ends: HashMap<usize, Option<usize>>,
}

/// Give the place after the spaces at a place. Takes the text and the place.
fn after_spaces(view: &str, at: usize) -> Result<usize, PatternError> {
    Ok(compiled(&SPACES)?.match_at(view, at)?.map_or(at, |spaces| spaces.end()))
}

impl CommentRun {
    /// Work out, for every place after a comment and its spaces in a text, where the first way
    /// through from there ends, from the last place to the first. Takes the text. Returns the walk,
    /// or why a search stopped.
    pub(crate) fn walk<'r, 'v>(&'r self, view: &'v str) -> Result<CommentRunWalk<'r, 'v>, PatternError> {
        let mut walk = CommentRunWalk { run: self, view, ends: HashMap::new() };
        if !compiled(self.head)?.is_match(view)? {
            return Ok(walk);
        }
        let mut places = Vec::new();
        for (close, _) in view.match_indices("*/") {
            places.push(after_spaces(view, close + 2)?);
        }
        places.sort_unstable_by(|left, right| right.cmp(left));
        places.dedup();
        for place in places {
            let end = walk.end_from(place)?;
            walk.ends.insert(place, end);
        }
        Ok(walk)
    }

    /// Tell whether the pattern matches anywhere in a text. Takes the text. Returns the answer, or
    /// why a search stopped.
    pub(crate) fn is_match(&self, view: &str) -> Result<bool, PatternError> {
        Ok(self.walk(view)?.first_from(0)?.is_some())
    }
}

impl CommentRunWalk<'_, '_> {
    /// Give where the first way through from a place ends: another comment, the shortest body
    /// first, then the tail. Every place after it must be worked out already. Takes the place.
    /// Returns the end of the match, or None.
    fn end_from(&self, at: usize) -> Result<Option<usize>, PatternError> {
        let view = self.view;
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
        Ok(compiled(self.run.tail)?.match_at(view, at)?.map(|tail| tail.end()))
    }

    /// Find the first match that starts at or after a place. Takes the place. Returns its start and
    /// end, or None, or why a search stopped.
    pub(crate) fn first_from(&self, from: usize) -> Result<Option<(usize, usize)>, PatternError> {
        if self.ends.is_empty() && !compiled(self.run.head)?.is_match(self.view)? {
            return Ok(None);
        }
        for head in compiled(self.run.head)?.matches_from(self.view, from) {
            let head = head?;
            let end = match self.ends.get(&head.end()) {
                Some(end) => *end,
                None => self.end_from(head.end())?,
            };
            if let Some(end) = end {
                return Ok(Some((head.start(), end)));
            }
        }
        Ok(None)
    }
}
