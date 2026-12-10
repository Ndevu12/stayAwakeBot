//! Reads the shape of a command line: the simple commands it runs, whether it is one plain call of a
//! named program, and whether it downloads or decodes code and runs it. Text is read as Python holds
//! it, lone surrogates in place.

mod decoding;
mod downloads;
mod stages;

use std::sync::LazyLock;

use saw_utils::characters::is_identifier;
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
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
fn tokens(text: SurrogateStr<'_>) -> Result<Option<Vec<SurrogateText>>, PatternError> {
    let decoded = ansi_c_decoded(text)?.view().replace('\n', " ; ");
    Ok(split(decoded.view(), Splitting { operators: true, comments: true }).ok())
}

/// Give the name of the program a word names: its base name in lower case, an interpreter's or a
/// shell's version suffix dropped. Takes the word. Returns the name, or why a search stopped.
pub fn name_of(token: SurrogateStr<'_>) -> Result<SurrogateText, PatternError> {
    let base = token.after_last('/').lowercase();
    let versioned = compiled(&VERSIONED)?.match_at_start_text(base.view())?.and_then(|found| found.group(1).map(SurrogateStr::to_text));
    Ok(versioned.unwrap_or(base))
}

/// Find the program a simple command runs and its arguments, a wrapper looked through to the first
/// shell or interpreter it names, else its first operand. Takes the words. Returns the name and the
/// arguments, or why a search stopped.
fn runner(words: &[SurrogateText]) -> Result<(SurrogateText, Vec<SurrogateText>), PatternError> {
    let rest: Vec<&SurrogateText> = words.iter().filter(|word| !word.view().split_once('=').is_some_and(|(name, _)| is_identifier(name))).collect();
    let Some(first) = rest.first() else { return Ok((SurrogateText::from(""), Vec::new())) };
    let tail = |from: usize| rest[from..].iter().map(|word| (*word).clone()).collect::<Vec<SurrogateText>>();
    let head = name_of(first.view())?;
    if !head.view().is_one_of(&WRAPPERS) {
        return Ok((head, tail(1)));
    }
    for (at, word) in rest.iter().enumerate().skip(1) {
        let name = name_of(word.view())?;
        if name.view().is_one_of(&SHELLS) || name.view().is_one_of(&CODE_FROM_INPUT) {
            return Ok((name, tail(at + 1)));
        }
    }
    for (at, word) in rest.iter().enumerate().skip(1) {
        if !word.view().starts_with("-") {
            return Ok((name_of(word.view())?, tail(at + 1)));
        }
    }
    Ok((SurrogateText::from(""), Vec::new()))
}

/// Group words into pipelines of simple commands. Takes the words. Returns the pipelines.
fn commands(tokens: &[SurrogateText]) -> Vec<Vec<Vec<SurrogateText>>> {
    let mut pipelines: Vec<Vec<Vec<SurrogateText>>> = vec![vec![Vec::new()]];
    for token in tokens {
        let last = pipelines.len() - 1;
        if token.view().is_one_of(&["|", "|&"]) {
            pipelines[last].push(Vec::new());
        } else if token.view().is_one_of(&OPERATORS) {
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
pub fn not_plain(text: SurrogateStr<'_>) -> Result<Vec<String>, PatternError> {
    let Some(tokens) = tokens(text)? else { return Ok(vec!["its command line does not parse".to_string()]) };
    let mut reasons: Vec<String> = Vec::new();
    let positional_free = compiled(&POSITIONAL)?.replace_all_text(text, &mut |_| SurrogateText::from("argument"))?;
    if compiled(&SHELL_SYNTAX)?.is_match_text(positional_free.view())? {
        reasons.push("it is a shell command line, not a single program".to_string());
    }
    for line in commands(&tokens) {
        for words in line {
            let (name, args) = runner(&words)?;
            let reason = if name.view().is_one_of(&SHELLS) {
                format!("it runs a shell ({})", name.with_surrogates_replaced())
            } else if inline(name.view(), &args) {
                format!("it hands code to {} inline", name.with_surrogates_replaced())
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
pub fn simple_commands(text: SurrogateStr<'_>) -> Result<Vec<Vec<SurrogateText>>, PatternError> {
    Ok(tokens(text)?.map(|tokens| commands(&tokens).into_iter().flatten().collect()).unwrap_or_default())
}
