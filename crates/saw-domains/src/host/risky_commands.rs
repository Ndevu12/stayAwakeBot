//! The commands worth a prompt before a coding agent runs them, and the command a standing approval
//! rule lets an agent run.

use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::program_text::words;

/// The commands worth a prompt before an agent runs them.
pub const RISKY: &[&str] = &[
    "npx", "npm", "pnpm", "yarn", "node", "ssh", "scp", "curl", "wget", "bash", "sh", "zsh", "eval", "sed", "awk",
    "python", "python3", "rm", "sudo", "chmod", "chown", "dd", "nc", "openssl", "gh", "bun", "bunx", "deno", "make",
    "mvn", "gradle", "go", "cargo", "pip", "uv", "docker", "kubectl", "supabase",
];

static INSIDE_A_TOOL: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"^\s*\w+\(([^)]*)\)\s*$"));
static LEADING_ENV: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"^\w+=[^\s]*$"));

fn compiled(pattern: &'static LazyLock<Result<Pattern, PatternError>>) -> Result<&'static Pattern, PatternError> {
    pattern.as_ref().map_err(Clone::clone)
}

/// Read the command a standing approval rule lets an agent run. Takes the rule. Returns the
/// command's name, or None when the rule names none.
pub fn invoked_by(rule: &str) -> Result<Option<String>, PatternError> {
    let inner = compiled(&INSIDE_A_TOOL)?.match_at(rule, 0)?;
    let mut payload = inner.as_ref().and_then(|found| found.group(1)).unwrap_or(rule);
    if inner.is_none()
        && let Some((before, _)) = payload.split_once(':')
    {
        payload = before;
    }
    let spaced = payload.replace(':', " ");
    for token in words(&spaced) {
        if compiled(&LEADING_ENV)?.match_at(token, 0)?.is_some() {
            continue;
        }
        let name = token.rsplit('/').next().unwrap_or(token).trim_matches(['"', '\'']);
        return Ok((!name.is_empty()).then(|| name.to_string()));
    }
    Ok(None)
}

/// Name the risky command a rule grants. Takes the rule. Returns it, or None when the rule grants
/// no risky command.
pub fn named_in(rule: &str) -> Result<Option<String>, PatternError> {
    Ok(invoked_by(rule)?.filter(|name| RISKY.contains(&name.as_str())))
}
