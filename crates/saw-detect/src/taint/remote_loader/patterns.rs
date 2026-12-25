//! The patterns a remote loader is written in: how a name is bound, read from the environment,
//! decoded, fetched and run.

use std::sync::LazyLock;

use saw_utils::patterns::{Compiled, Pattern, PatternError, compiled, escape};

use crate::taint::flow::{DECODE, MAX_DECODE_VARS, RUNNERS_BUT_EXEC};
use crate::taint::text_places::{literal_alternation, name_alternation};
use crate::taint::vocabulary::{NETWORK_CALLS, NETWORK_MODULES, VM_RUNS};

pub(super) const BINDING: &str = r"(?:(?:const|let|var)\s+)?(?<![.\w$])([A-Za-z_$][\w$]*)\s*=(?!=)\s*";
pub(super) const AWAITED: &str = r"(?:await\s+)?";
/// The awaits and opening parentheses a run's argument may start with.
pub(super) const ARG_LEAD: &str = r"(?:await\s+|\(\s*)*";
pub(super) const NAME_END: &str = r"(?![\w$])";

pub(super) static ANCHOR: Compiled = LazyLock::new(|| Pattern::new(r"process\s*\.\s*env"));
pub(super) const ENV: &str = r"process\s*\.\s*env\b";
pub(super) static ENV_DECODE: LazyLock<String> = LazyLock::new(|| [DECODE.as_str(), r"\s*", ENV].concat());
pub(super) static DECODE_CALL: Compiled = LazyLock::new(|| Pattern::new(&DECODE));
pub(super) static ENV_DECODE_CALL: Compiled = LazyLock::new(|| Pattern::new(&ENV_DECODE));
pub(super) static ENV_VALUE_TO_VAR: Compiled = LazyLock::new(|| Pattern::new(&[BINDING, ENV].concat()));
pub(super) static ENV_DESTRUCTURED: Compiled = LazyLock::new(|| Pattern::new(&[r"(?:const|let|var)\s*\{([^{}]{1,200})\}\s*=\s*", ENV].concat()));
pub(super) static DESTRUCTURED_NAME: Compiled = LazyLock::new(|| Pattern::new(r"(?:^|,)\s*(?:[\w$]+\s*:\s*)?([A-Za-z_$][\w$]*)"));
/// A name bound to what a network module exports.
pub(super) static NETWORK_BINDING: Compiled = LazyLock::new(|| {
    Pattern::new(
        &[
            r"(?:\bimport\s+([A-Za-z_$][\w$]*)\s*(?:,\s*\{[^}]{0,200}\})?\s+from\s*",
            r"|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:require\s*\(\s*|\(\s*await\s+import\s*\(\s*))",
            r#"['"](?:node:)?"#,
            &literal_alternation(&NETWORK_MODULES),
            r#"['"]"#,
        ]
        .concat(),
    )
});
/// The calls that run what they are given: eval in its direct, indirect and global forms, a built
/// function, the vm module's runners and the command runners.
pub(super) static SINK_HEAD: LazyLock<String> = LazyLock::new(|| {
    [
        r"(?:(?<![.\w$])eval\s*\(|\(\s*0\s*,\s*eval\s*\)\s*\(|(?<![.\w$])(?:globalThis|window|global|self)\s*\.\s*eval\s*\(",
        r"|(?<![.\w$])(?:new\s+)?Function\s*\((?:[^()\n]{0,160},)?",
        r"|(?:\.\s*|(?<![.\w$]))",
        &literal_alternation(&VM_RUNS),
        r"\s*\(|\bnew\s+(?:vm\s*\.\s*)?Script\s*\(|(?<![\w$])",
        RUNNERS_BUT_EXEC.as_str(),
        r"\s*\()\s*",
    ]
    .concat()
});
/// A promise handler: a function or arrow taking one name, or eval or Function itself.
pub(super) static THEN_HANDLER: Compiled = LazyLock::new(|| {
    Pattern::new(concat!(
        r"\.\s*then\s*\(\s*(?:(?:async\s+)?function\s*[\w$]*\s*\(\s*([A-Za-z_$][\w$]*)\s*\)",
        r"|(?:async\s+)?\(?\s*([A-Za-z_$][\w$]*)\s*\)?\s*=>|(eval|Function)\s*\))"
    ))
});

/// Write the calls that fetch in a source: the known calls and each name bound to a network module.
pub(super) fn callee(kept: &str) -> Result<String, PatternError> {
    let mut aliases = Vec::new();
    for binding in compiled(&NETWORK_BINDING)?.matches_from(kept, 0).take(MAX_DECODE_VARS) {
        let binding = binding?;
        aliases.extend(binding.group(1).or(binding.group(2)).map(escape));
    }
    let aliases = if aliases.is_empty() { String::new() } else { format!(r"|(?:{})(?:\s*\.\s*(?:get|post|request|default))?", aliases.join("|")) };
    Ok(format!(r"(?<![.\w$])(?:(?:globalThis|window|global|self)\s*\.\s*)?(?:{}{aliases})\s*\(\s*", name_alternation(&NETWORK_CALLS)))
}

/// Build the pattern of a run whose argument starts with a value.
pub(super) fn run_of(value: &str) -> Result<Pattern, PatternError> {
    Pattern::new(&[SINK_HEAD.as_str(), ARG_LEAD, value].concat())
}

/// Build the pattern of a JavaScript `data:` module import built from a name.
pub(super) fn data_module_of(escaped: &str) -> Result<Pattern, PatternError> {
    Pattern::new(
        &[
            r#"(?<![.\w$])import\s*\(\s*['"\x60]\s*data:[^'"\x60\n]{0,80}?(?:[jJ]ava|[eE]cma)[sS]cript[^'"\x60\n]{0,80}?(?:['"]\s*\+\s*|\$\{\s*)"#,
            r"(?:(?:encodeURIComponent|btoa|String)\s*\(\s*|Buffer\s*\.\s*from\s*\(\s*)?",
            ARG_LEAD,
            escaped,
            NAME_END,
        ]
        .concat(),
    )
}
