//! Reads the shape of a command line: the simple commands it runs, whether it is one plain call of a
//! named program, and whether it downloads or decodes code and runs it.

mod decoding;
mod downloads;
mod stages;

use std::sync::LazyLock;

use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::shell_words::{Splitting, split};

pub use decoding::ansi_c_decoded;
pub use downloads::{
    FETCH_OR_DECODE_THEN_RUN, feeds_a_download_to_a_runner, fetches_or_decodes_then_runs, runs_downloaded_or_decoded_code, split_quotes_joined,
};
use stages::inline;

/// The shells, and the words that run a file in the current shell.
pub const SHELLS: [&str; 17] = ["sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "tcsh", "csh", "yash", "rbash", "pwsh", "powershell", "cmd", "source", "."];
/// The programs that fetch from the network.
pub const FETCHERS: [&str; 19] =
    ["curl", "wget", "nc", "ncat", "netcat", "socat", "aria2c", "fetch", "ftp", "tftp", "scp", "sftp", "rsync", "ssh", "http", "https", "lwp-request", "lwp-download", "get"];
const CODE_FROM_INPUT: [&str; 16] =
    ["python", "pypy", "node", "nodejs", "bun", "deno", "perl", "ruby", "php", "lua", "luajit", "rscript", "r", "julia", "tclsh", "osascript"];
const INLINE_FLAGS: [(&str, &str); 14] = [
    ("python", "c"), ("pypy", "c"), ("node", "ep"), ("nodejs", "ep"), ("bun", "e"), ("perl", "eE"), ("ruby", "e"), ("php", "rR"),
    ("rscript", "e"), ("r", "e"), ("lua", "e"), ("luajit", "e"), ("julia", "e"), ("osascript", "e"),
];
const INLINE_LONG: [&str; 6] = ["--eval", "--print", "--command", "--execute", "--exec", "--run"];
const WRAPPERS: [&str; 22] = [
    "env", "sudo", "doas", "command", "exec", "nohup", "nice", "setsid", "stdbuf", "time", "timeout", "busybox", "xargs", "chronic",
    "unbuffer", "flock", "script", "su", "runuser", "chroot", "ionice", "taskset",
];
const OPERATORS: [&str; 18] = ["|", "||", "&", "&&", ";", ";;", "<", ">", ">>", "<<", "<<<", "(", ")", "|&", "<&", ">&", "<>", ">|"];

static VERSIONED: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r"^(python|pypy|perl|ruby|php|lua|luajit|node|tclsh|bash|zsh|ksh|pwsh)[\d.]*(?:\.exe)?$"));
static SHELL_SYNTAX: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"[$`\\\n\r;|&<>(){}\[\]*?!#]"));
static POSITIONAL: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"(?<![\w$])\$[0-9@*](?![\w{(])"));

/// Give a compiled pattern. Takes its lazily compiled form. Returns it, or why it does not compile.
pub(crate) fn compiled(pattern: &'static LazyLock<Result<Pattern, PatternError>>) -> Result<&'static Pattern, PatternError> {
    pattern.as_ref().map_err(Clone::clone)
}

/// Split a command line into shell words, each operator a word of its own and each newline a `;`.
/// Takes the text. Returns the words, None for a line that does not split, or why a search stopped.
fn tokens(text: &str) -> Result<Option<Vec<String>>, PatternError> {
    let decoded = ansi_c_decoded(text)?.replace('\n', " ; ");
    Ok(split(&decoded, Splitting { operators: true, comments: true }).ok())
}

/// Give the name of the program a word names: its base name in lower case, an interpreter's or a
/// shell's version suffix dropped. Takes the word. Returns the name, or why a search stopped.
pub fn name_of(token: &str) -> Result<String, PatternError> {
    let base = token.rsplit('/').next().unwrap_or(token).to_lowercase();
    Ok(match compiled(&VERSIONED)?.match_at(&base, 0)?.and_then(|found| found.group(1).map(String::from)) {
        Some(name) => name,
        None => base,
    })
}

/// Tell whether a word is a variable name: a letter or an underscore, then letters, numbers or
/// underscores. Takes the word. Returns the answer.
fn is_identifier(word: &str) -> bool {
    let mut chars = word.chars();
    chars.next().is_some_and(|ch| ch == '_' || ch.is_alphabetic()) && chars.all(|ch| ch == '_' || ch.is_alphanumeric())
}

/// Find the program a simple command runs and its arguments, a wrapper looked through to the first
/// shell or interpreter it names, else its first operand. Takes the words. Returns the name and the
/// arguments, or why a search stopped.
fn runner(words: &[String]) -> Result<(String, Vec<String>), PatternError> {
    let rest: Vec<&String> = words.iter().filter(|word| !word.split_once('=').is_some_and(|(name, _)| is_identifier(name))).collect();
    let Some(first) = rest.first() else { return Ok((String::new(), Vec::new())) };
    let tail = |from: usize| rest[from..].iter().map(|word| (*word).clone()).collect::<Vec<String>>();
    let head = name_of(first)?;
    if !WRAPPERS.contains(&head.as_str()) {
        return Ok((head, tail(1)));
    }
    for (at, word) in rest.iter().enumerate().skip(1) {
        let name = name_of(word)?;
        if SHELLS.contains(&name.as_str()) || CODE_FROM_INPUT.contains(&name.as_str()) {
            return Ok((name, tail(at + 1)));
        }
    }
    for (at, word) in rest.iter().enumerate().skip(1) {
        if !word.starts_with('-') {
            return Ok((name_of(word)?, tail(at + 1)));
        }
    }
    Ok((String::new(), Vec::new()))
}

/// Group words into pipelines of simple commands. Takes the words. Returns the pipelines.
fn commands(tokens: &[String]) -> Vec<Vec<Vec<String>>> {
    let mut pipelines: Vec<Vec<Vec<String>>> = vec![vec![Vec::new()]];
    for token in tokens {
        let last = pipelines.len() - 1;
        if token == "|" || token == "|&" {
            pipelines[last].push(Vec::new());
        } else if OPERATORS.contains(&token.as_str()) {
            pipelines.push(vec![Vec::new()]);
        } else {
            let stage = pipelines[last].len() - 1;
            pipelines[last][stage].push(token.clone());
        }
    }
    pipelines
        .into_iter()
        .filter(|line| line.iter().any(|stage| !stage.is_empty()))
        .map(|line| line.into_iter().filter(|stage| !stage.is_empty()).collect())
        .collect()
}

/// Explain why a command line is more than one plain program call. Takes the text. Returns the
/// reasons, empty only for plain words, or why a search stopped.
pub fn not_plain(text: &str) -> Result<Vec<String>, PatternError> {
    let Some(tokens) = tokens(text)? else { return Ok(vec!["its command line does not parse".to_string()]) };
    let mut reasons: Vec<String> = Vec::new();
    let positional_free = compiled(&POSITIONAL)?.replace_all(text, &mut |_| "argument".to_string())?;
    if compiled(&SHELL_SYNTAX)?.is_match(&positional_free)? {
        reasons.push("it is a shell command line, not a single program".to_string());
    }
    for line in commands(&tokens) {
        for words in line {
            let (name, args) = runner(&words)?;
            let reason = if SHELLS.contains(&name.as_str()) {
                format!("it runs a shell ({name})")
            } else if inline(&name, &args) {
                format!("it hands code to {name} inline")
            } else {
                continue;
            };
            if !reasons.contains(&reason) {
                reasons.push(reason);
            }
        }
    }
    Ok(reasons)
}

/// List the simple commands a line runs, across its pipelines and operators. Takes the text. Returns
/// each as its words, none when it does not split, or why a search stopped.
pub fn simple_commands(text: &str) -> Result<Vec<Vec<String>>, PatternError> {
    Ok(tokens(text)?.map(|tokens| commands(&tokens).into_iter().flatten().collect()).unwrap_or_default())
}
