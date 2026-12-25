//! Finds the obfuscated ways to reach a code runner: an indirect comma call, an alias of `eval` or
//! `Function` that is called, and a key naming one that is used for a computed call.

use saw_utils::patterns::{Pattern, PatternError, escape};

use super::patterns::{BARE_BINDING_END, BIND_DANGEROUS_KEY, BIND_EVAL_FN, INDIRECT_EVAL, NEW_CLONE_PREFIX, NOT_A_DECLARATION, NOT_A_METHOD_BODY};
use crate::taint::text_places::{after_chars, before_chars};
use saw_utils::patterns::compiled;

/// The characters after a binding in which its call is looked for.
const ALIAS_CALL_WINDOW: usize = 240;
/// The shortest alias looked for anywhere after its binding.
const FAR_ALIAS_MIN_NAME: usize = 3;
const CLONE_PREFIX_CHARACTERS: usize = 48;

/// Tell whether folded source reaches a code runner in an obfuscated way. Takes the source, its
/// string concatenations folded. Returns the answer, or why a search stopped.
pub(super) fn has_obfuscated_exec_forms(view: &str) -> Result<bool, PatternError> {
    if compiled(&INDIRECT_EVAL)?.is_match(view)? {
        return Ok(true);
    }
    for binding in compiled(&BIND_EVAL_FN)?.matches_from(view, 0) {
        let binding = binding?;
        let direct = binding.group(1).filter(|alias| !alias.is_empty());
        let Some(alias) = direct.or(binding.group(2).filter(|alias| !alias.is_empty())) else { continue };
        let name = escape(alias);
        let after = binding.end();
        let far = direct.is_some() && alias.chars().count() >= FAR_ALIAS_MIN_NAME && compiled(&BARE_BINDING_END)?.match_at(view, after)?.is_some();
        let near = &view[after..after_chars(view, after, ALIAS_CALL_WINDOW)];
        if Pattern::new(&[r"(?<![\w$])", &name, r"\s*\("].concat())?.is_match(near)? {
            return Ok(true);
        }
        if far && Pattern::new(&[NOT_A_DECLARATION, &name, r"\s*\(", NOT_A_METHOD_BODY].concat())?.is_match(&view[after..])? {
            return Ok(true);
        }
    }
    for binding in compiled(&BIND_DANGEROUS_KEY)?.matches_from(view, 0) {
        let binding = binding?;
        let name = escape(binding.group(1).unwrap_or_default());
        let window = &view[binding.end()..after_chars(view, binding.end(), ALIAS_CALL_WINDOW)];
        for call in Pattern::new(&[r"\[\s*", &name, r"\s*\]\s*\("].concat())?.matches_from(window, 0) {
            let start = call?.start();
            if compiled(&NEW_CLONE_PREFIX)?.is_match(&window[before_chars(window, start, CLONE_PREFIX_CHARACTERS)..start])? {
                continue;
            }
            return Ok(true);
        }
    }
    Ok(false)
}
