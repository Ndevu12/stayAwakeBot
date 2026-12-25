//! Grades a hook script git may run: a known payload, a download or a font file it runs, saw's own
//! hook altered, or packed code.

use std::sync::LazyLock;

use saw_utils::encodings::surrogate_text::SurrogateStr;
use saw_utils::patterns::{Pattern, PatternError};

use super::grading::{Grader, Judgement, Tier, is_comment};
use super::surface::Hook;
use crate::lines::split_lines;
use crate::matchers::MatcherError;
use crate::matchers::command_shape::fetches_or_decodes_then_runs;
use saw_utils::patterns::compiled;

static SCRIPT_SHEBANG: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"^#!.{0,200}?\b(?:node|nodejs|bun|deno)\b"));

impl Grader<'_> {
    /// Grade a hook script. Takes the hook. Returns the judgement, None for a hook that cannot be
    /// read or that git does not run and carries nothing, or why a search or the obfuscation
    /// analysis stopped.
    pub fn hook(&self, hook: &Hook) -> Result<Option<Judgement>, MatcherError> {
        let judged = |tier, reason: String| Judgement::new(tier, &hook.path, &hook.name, reason);
        let carries = |tier, reason: &str| {
            let mut judgement = judged(tier, reason.to_string());
            judgement.payload_files = vec![hook.path.clone()];
            Some(judgement)
        };
        let Some(size) = self.disk.size(&hook.path) else { return Ok(None) };
        if size > self.max_bytes {
            return Ok(Some(judged(Tier::Heuristic, "hook is too large to read".to_string())));
        }
        let Some(text) = self.disk.read_regular_text(&hook.path) else { return Ok(None) };
        if let Some(id) = self.known_payload(&text)? {
            return Ok(carries(Tier::Confirmed, &format!("hook matches {id}")));
        }
        if hook.runs {
            for line in split_lines(&text).into_iter().filter(|line| !is_comment(line)) {
                if fetches_or_decodes_then_runs(SurrogateStr::Text(line))? {
                    return Ok(carries(Tier::Confirmed, "hook downloads or decodes code and runs it"));
                }
            }
            if self.runs_a_font(&text)? {
                return Ok(carries(Tier::Confirmed, "hook runs a font file"));
            }
        }
        if !hook.runs {
            return Ok(None);
        }
        if (self.saws_own_hooks.claims_to_be_saws)(&text)? {
            return Ok(if (self.saws_own_hooks.is_exactly_saws)(&text)? {
                None
            } else {
                Some(judged(Tier::Heuristic, "saw's own hook has been altered".to_string()))
            });
        }
        if compiled(&SCRIPT_SHEBANG)?.is_match(&text)?
            && let Some(reason) = (self.analyze)(&text, ".js", false)?
        {
            return Ok(Some(judged(Tier::Heuristic, format!("hook is obfuscated ({reason})"))));
        }
        Ok(Some(judged(Tier::Informational, "git runs this hook".to_string())))
    }
}
