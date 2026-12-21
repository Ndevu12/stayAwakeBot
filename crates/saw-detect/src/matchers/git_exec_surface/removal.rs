//! The checks a remediation takes from the grading: the payload check, the judgements over a
//! surface, and the check a value passes before it is taken out.

use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateStr;
use saw_utils::patterns::PatternError;

use super::grading::{Grader, Judgement};
use super::surface::GitExecView;
use super::GitExecSurfaceMatcher;
use crate::matchers::base::{ContentCheck, build_any_payload_check};
use crate::matchers::content::Corroborators;
use crate::matchers::payload_command::{font_tools_of, may_run_a_font};
use crate::matchers::MatcherError;
use crate::signatures::Signature;

/// Build the confirmed-payload check the grading uses from every content signature that means something outside its own files.
pub fn payload_check_for(every: &[Signature], holding_anywhere: bool) -> Result<ContentCheck, PatternError> {
    let content: Vec<Signature> = every
        .iter()
        .filter(|signature| signature.text("matcher") == Some("content") && !signature.get("only_in_its_own_files").is_some_and(Value::is_truthy))
        .cloned()
        .collect();
    build_any_payload_check(&content, holding_anywhere)
}

/// The check a remediation applies to a value before taking it out: a known payload held anywhere, or a font file it runs.
pub struct RemovablePayloadCheck {
    known: ContentCheck,
    font_tools: Vec<String>,
}

/// Build the check a remediation applies to a value before taking it out, from every signature.
pub fn removable_payload_check(every: &[Signature]) -> Result<RemovablePayloadCheck, PatternError> {
    Ok(RemovablePayloadCheck { known: payload_check_for(every, true)?, font_tools: font_tools_of(every) })
}

impl RemovablePayloadCheck {
    /// Say why a value carries a known payload, or None when it carries none.
    pub fn reason(&self, text: &str, corroborators: &Corroborators) -> Result<Option<String>, PatternError> {
        if let Some(id) = self.known.check(SurrogateStr::Text(text), corroborators)? {
            return Ok(Some(id));
        }
        Ok(may_run_a_font(SurrogateStr::Text(text), &self.font_tools, true)?.then(|| "a font file it runs".to_string()))
    }
}

impl GitExecSurfaceMatcher {
    /// Grade everything on a surface against the given signatures: one judgement per graded entry, in surface order.
    pub fn judge(&self, view: &GitExecView<'_>, every: &[Signature]) -> Result<Vec<Judgement>, MatcherError> {
        let payload_check = payload_check_for(every, false)?;
        let font_tools = font_tools_of(every);
        let grader = Grader {
            surface: &view.surface,
            disk: view.disk,
            payload_check: (&payload_check, &self.corroborators),
            max_bytes: view.max_file_bytes,
            font_tools: &font_tools,
            saws_own_hooks: &self.saws_own_hooks,
            analyze: &self.analyze,
        };
        let mut judgements = Vec::new();
        for command in &view.surface.commands {
            judgements.extend(grader.command(command)?.map(|mut judged| {
                judged.command = Some(command.clone());
                judged
            }));
        }
        for hook in &view.surface.hooks {
            judgements.extend(grader.hook(hook)?.map(|mut judged| {
                judged.hook = Some(hook.clone());
                judged
            }));
        }
        judgements.extend(grader.includes());
        Ok(judgements)
    }

    /// The corroborators the payload checks are held to.
    pub fn corroborators(&self) -> &Corroborators {
        &self.corroborators
    }
}
