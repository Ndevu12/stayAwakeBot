//! The commands worth a prompt before an agent runs them.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::program_text::words;

/// Every risky command, in name order.
pub const RISKY_IN_ORDER: [&str; 38] = [
    "awk", "bash", "bun", "bunx", "cargo", "chmod", "chown", "curl", "dd", "deno", "docker", "eval", "gh", "go",
    "gradle", "kubectl", "make", "mvn", "nc", "node", "npm", "npx", "openssl", "pip", "pnpm", "python", "python3",
    "rm", "scp", "sed", "sh", "ssh", "sudo", "supabase", "uv", "wget", "yarn", "zsh",
];

static INSIDE_A_TOOL: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"^\s*\w+\(([^)]*)\)\s*$"));
static LEADING_ENV: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"^\w+=[^\s]*$"));
static COMMAND_WORD: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"[A-Za-z0-9_.\-]+"));

fn pattern(compiled: &'static LazyLock<Result<Pattern, PatternError>>) -> Result<&'static Pattern, PatternError> {
    compiled.as_ref().map_err(Clone::clone)
}

/// Tell whether a command is one worth a prompt. Takes its name. Returns the answer.
pub fn is_risky(name: &str) -> bool {
    RISKY_IN_ORDER.contains(&name)
}

/// Name the command a standing approval rule lets an agent run. Takes the rule. Returns the
/// command, or none.
pub fn invoked_by(rule: &str) -> Result<Option<String>, PatternError> {
    let inner = pattern(&INSIDE_A_TOOL)?.search(rule)?;
    let mut payload = inner.as_ref().and_then(|found| found.group(1)).unwrap_or(rule);
    if inner.is_none() && payload.contains(':') {
        payload = payload.split(':').next().unwrap_or("");
    }
    let spaced = payload.replace(':', " ");
    for token in words(&spaced) {
        if pattern(&LEADING_ENV)?.is_match(token)? {
            continue;
        }
        let last = token.rsplit('/').next().unwrap_or(token);
        let name = last.trim_matches(|ch| ch == '"' || ch == '\'');
        return Ok((!name.is_empty()).then(|| name.to_string()));
    }
    Ok(None)
}

/// Name the risky command a standing approval rule grants. Takes the rule. Returns it in a list
/// of zero or one.
pub fn named_in(rule: &str) -> Result<Vec<String>, PatternError> {
    Ok(invoked_by(rule)?.filter(|name| is_risky(name)).into_iter().collect())
}

/// Name every risky command found whole among a text's words. Takes the text. Returns them in
/// name order.
pub fn named_anywhere(text: &str) -> Result<Vec<String>, PatternError> {
    let lowered = text.to_lowercase();
    let found = pattern(&COMMAND_WORD)?.find_all(&lowered)?;
    let present: BTreeSet<&str> = found.iter().map(|word| word.as_str()).collect();
    Ok(RISKY_IN_ORDER.iter().filter(|name| present.contains(**name)).map(|name| name.to_string()).collect())
}
