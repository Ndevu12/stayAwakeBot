//! Tells whether a command line downloads or decodes code and runs it.

use std::sync::LazyLock;

use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
use saw_utils::patterns::{Pattern, PatternError};

use super::stages::{reads_code, shell_scripts};
use super::{FETCHERS, ansi_c_decoded, commands, runner, tokens};
use saw_utils::patterns::compiled;

const MOST_SHELL_DEPTH: u32 = 3;

/// A download or a decode piped into a shell or an interpreter, or a download a shell evaluates or
/// reads through process substitution.
pub const FETCH_OR_DECODE_THEN_RUN: &str = concat!(
    r"\b(?:curl|wget)\b[^\n|]{0,512}+\|\s*(?:(?:sh|bash|zsh|dash|ksh)\b|(?:python[23]?|perl|ruby|node|php)\b(?!\s*(?:[\w/.]|-\S)))",
    r"|\beval\b[^\n]{0,256}\$\(\s*(?:curl|wget)\b",
    r"|(?:^|[;&|]|\s)(?:(?:sh|bash|zsh|dash|ksh)|(?:python[23]?|perl|ruby|node|php)|source)\b\s+<\(\s*(?:curl|wget)\b",
    r"|(?:^|[;&|])\s*\.\s+<\(\s*(?:curl|wget)\b",
    r"|\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{0,512}+\|\s*(?:(?:sh|bash|zsh|dash|ksh)\b|(?:python[23]?|perl|ruby|node|php)\b(?!\s*(?:[\w/.]|-\S)))",
);

const FETCHED: &str = r"(?:urlopen|urlretrieve|requests\.get|https?\.get|fetch(?=\s{0,8}\()|DownloadString|DownloadFile|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|recv|file_get_contents|curl|wget)";
const EVALUATOR: &str = r"(?:eval|exec|Function|execSync|runInThisContext)\s{0,8}\(";

static FETCH_OR_DECODE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(FETCH_OR_DECODE_THEN_RUN));
static DECODE_THEN_EVAL: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::new(concat!(
        r"\b(?:eval|exec|Function|execSync|runInThisContext)\s{0,8}\(\s{0,8}[^;)\n]{0,64}?",
        r"\b(?:atob|Buffer\.from|b64decode|fromCharCode|decompress|fromhex|unhexlify)\b",
    ))
});
static FETCH_THEN_EVAL: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::ignoring_case(&format!(r"\b{EVALUATOR}[^\n]{{0,256}}?\b{FETCHED}\b|\b{FETCHED}\b[^\n]{{0,256}}?\b{EVALUATOR}"))
});
static FETCHED_ANYWHERE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(&format!(r"\b{FETCHED}\b")));
static POWERSHELL_EVAL: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::ignoring_case(r"\|\s{0,8}(?:iex|Invoke-Expression)\b|\b(?:pwsh|powershell)(?:\.exe)?\b[^\n]{0,512}?\b(?:iex|Invoke-Expression)\b")
});
static SUBSTITUTED_FETCH: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::ignoring_case(r#"\b(?:sh|bash|zsh|dash|ksh)\s{1,8}-[a-zA-Z]{0,4}c\s{1,8}["']?\$\(\s{0,8}(?:curl|wget)\b"#));
static SHELL_READS_DOWNLOAD: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| {
    Pattern::new(concat!(
        r"(?:(?:^|[\s;&|(])(?:\S*/)?(?:sh|bash|zsh|dash|ksh|ash)(?:\s+-\S+){0,4}\s*<",
        r"|(?:^|[;&|(])\s*(?:source|\.))\s*<\(\s*",
        r"(?:\S*/)?(?:curl|wget|nc|ncat|socat|aria2c|ssh|scp|rsync|ftp|tftp)\b",
    ))
});
static SPLIT_QUOTES: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r#"''|""|\\(?=\w)"#));

/// Remove the empty quotes and the backslashes before word characters that split a word. Takes the
/// text. Returns it joined, or why a search stopped.
pub fn split_quotes_joined(text: SurrogateStr<'_>) -> Result<SurrogateText, PatternError> {
    compiled(&SPLIT_QUOTES)?.replace_all_text(text, &mut |_| SurrogateText::from(""))
}

/// Tell whether a line pipes a download or a decode into a shell or an interpreter, or has a shell
/// evaluate or read a download. Takes the line. Returns the answer, or why a search stopped.
pub fn fetches_or_decodes_then_runs(line: SurrogateStr<'_>) -> Result<bool, PatternError> {
    compiled(&FETCH_OR_DECODE)?.is_match_text(line)
}

/// Tell whether a command line downloads or decodes code and runs it. Takes the text. Returns the
/// answer, or why a search stopped.
pub fn runs_downloaded_or_decoded_code(text: SurrogateStr<'_>) -> Result<bool, PatternError> {
    let joined = split_quotes_joined(text)?;
    let joined = joined.view();
    Ok(compiled(&FETCH_OR_DECODE)?.is_match_text(joined)?
        || compiled(&DECODE_THEN_EVAL)?.is_match_text(joined)?
        || compiled(&FETCH_THEN_EVAL)?.is_match_text(joined)?
        || (compiled(&POWERSHELL_EVAL)?.is_match_text(joined)? && compiled(&FETCHED_ANYWHERE)?.is_match_text(joined)?)
        || compiled(&SUBSTITUTED_FETCH)?.is_match_text(joined)?
        || feeds_a_download_to_a_runner(text)?)
}

/// Tell whether a stage that downloads feeds, through a pipe, a later stage that runs what it reads
/// as code, or a shell reads a download through process substitution, inside a script a shell is
/// handed with `-c` too. Takes the text. Returns the answer, or why a search stopped.
pub fn feeds_a_download_to_a_runner(text: SurrogateStr<'_>) -> Result<bool, PatternError> {
    feeds_at_depth(text, 0)
}

/// Tell whether a command line feeds a download to a runner. Takes the text and how many `-c`
/// scripts deep it sits. Returns the answer, or why a search stopped.
fn feeds_at_depth(text: SurrogateStr<'_>, depth: u32) -> Result<bool, PatternError> {
    if compiled(&SHELL_READS_DOWNLOAD)?.is_match_text(ansi_c_decoded(text)?.view())? {
        return Ok(true);
    }
    let Some(tokens) = tokens(text)? else { return Ok(false) };
    if depth < MOST_SHELL_DEPTH {
        for script in shell_scripts(&tokens)? {
            if feeds_at_depth(script.view(), depth + 1)? {
                return Ok(true);
            }
        }
    }
    for line in commands(&tokens) {
        let stages = line.iter().map(|words| runner(words)).collect::<Result<Vec<_>, _>>()?;
        for (at, (name, _)) in stages.iter().enumerate() {
            if name.view().is_one_of(&FETCHERS) && stages[at + 1..].iter().any(|(name, args)| reads_code(name.view(), args)) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
