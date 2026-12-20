//! Tells what in a command line marks it as running a payload: a download handed to an interpreter,
//! a font file it may run, or a known loader. Lines are read as Python holds them, lone surrogates in
//! place.

use std::sync::LazyLock;

use saw_utils::characters::{is_space, point_holds};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::{SurrogateStr, SurrogateText};
use saw_utils::invocation::resolve_invocation;
use saw_utils::patterns::{Pattern, PatternError};
use saw_utils::shell_words::{Splitting, split};

use crate::matchers::base::ContentCheck;
use crate::matchers::command_shape::{name_of, not_plain, runs_downloaded_or_decoded_code, simple_commands};
use crate::matchers::content::Corroborators;
use crate::signatures::Signature;
use saw_utils::patterns::compiled;

const OUTPUT_OPTIONS: [&str; 5] = ["-o", "--out", "--output", "--out-file", "--output-file"];
const CODE_TAKING_FLAGS: [&str; 10] = ["--eval", "--print", "--command", "--execute", "--exec", "--run", "--require", "--import", "--preload", "--loader"];
const CODE_TAKING_LETTERS: &str = "eEpcxr";
const NODE: [&str; 2] = ["node", "nodejs"];

static FONT_FILE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(r"\.(?:woff2?|ttf|otf|eot)\b"));
static EDITOR_VARIABLE: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"\$\{[^${}\s]{1,200}\}"));
static EXECUTABLE_SUFFIX: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(r"\.(?:exe|cmd|bat)$"));
static SHORT_FLAGS: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"-[A-Za-z]{1,20}"));
static PLAIN_PATH: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"[\w./@+-]{1,500}"));
static FONT_ENDING: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(r"\.(?:woff2?|ttf|otf|eot)$"));
static JS_SCRIPT_ENDING: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::ignoring_case(r"\.[mc]?[jt]sx?$"));

/// Replace each editor variable of a line with a plain word. Takes the line. Returns the new line, or
/// why a search stopped.
fn without_editor_variables(line: SurrogateStr<'_>) -> Result<SurrogateText, PatternError> {
    compiled(&EDITOR_VARIABLE)?.replace_all_text(line, &mut |_| SurrogateText::from("variable"))
}

/// Tell whether Node is told to run a file whose extension is not JavaScript or TypeScript. Takes the
/// line. Returns the answer, or why a search stopped.
fn runs_a_disguised_asset(line: SurrogateStr<'_>) -> Result<bool, PatternError> {
    for words in simple_commands(line)? {
        let invocation = resolve_invocation(&words);
        let interpreter = invocation.interpreter.clone().unwrap_or_else(|| SurrogateText::from(""));
        if !name_of(interpreter.view())?.view().is_one_of(&NODE) {
            continue;
        }
        let Some(path) = invocation.payload_path.filter(|path| !path.view().is_empty() && Some(path) != invocation.interpreter.as_ref()) else { continue };
        let name = path.view().after_last('/');
        if name.contains('.') && !compiled(&JS_SCRIPT_ENDING)?.is_match_text(name)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Give the words of a line that is one plain call of a program, its program named without an
/// executable suffix and in lower case, editor variables read as plain words. Takes the line. Returns
/// the words, None for more than one plain call, or why a search stopped.
pub fn plain_call(line: SurrogateStr<'_>) -> Result<Option<Vec<SurrogateText>>, PatternError> {
    let plain = without_editor_variables(line)?;
    let words: Vec<SurrogateStr<'_>> = plain.view().split_where(|point| point_holds(point, is_space)).into_iter().filter(|word| !word.is_empty()).collect();
    if words.is_empty() || !not_plain(plain.view())?.is_empty() {
        return Ok(None);
    }
    let program = compiled(&EXECUTABLE_SUFFIX)?.replace_all_text(words[0], &mut |_| SurrogateText::from(""))?.view().lowercase();
    Ok(Some(std::iter::once(program).chain(words[1..].iter().map(|word| word.to_text())).collect()))
}

/// List the values a command line gives its output options. Takes the words. Returns the values.
fn output_values(words: &[SurrogateText]) -> Vec<SurrogateText> {
    let mut values = Vec::new();
    for (at, word) in words.iter().enumerate() {
        let (option, value) = word.view().split_once('=').map_or((word.view(), None), |(option, value)| (option, Some(value)));
        if !option.is_one_of(&OUTPUT_OPTIONS) {
            continue;
        }
        match value {
            Some(value) => values.push(value.to_text()),
            None => values.extend(words.get(at + 1).cloned()),
        }
    }
    values
}

/// Tell whether a word is a flag that hands a program code or a file to load. Takes the word. Returns
/// the answer, or why a search stopped.
fn hands_over_code(word: SurrogateStr<'_>) -> Result<bool, PatternError> {
    let flag = word.split_once('=').map_or(word, |(flag, _)| flag);
    if flag.is_one_of(&CODE_TAKING_FLAGS) {
        return Ok(true);
    }
    let letters = flag.points().skip(1).filter_map(char::from_u32);
    Ok(compiled(&SHORT_FLAGS)?.is_full_match_text(flag)? && letters.into_iter().any(|letter| CODE_TAKING_LETTERS.contains(letter)))
}

/// Tell whether a line is one plain call, handed no code by a flag, that names a font file only as
/// the file an output option writes, and whose program is not a font. Takes the line. Returns the
/// answer, or why a search stopped.
fn only_writes_fonts(line: SurrogateStr<'_>) -> Result<bool, PatternError> {
    let plain = without_editor_variables(line)?;
    if !not_plain(plain.view())?.is_empty() {
        return Ok(false);
    }
    let Ok(words) = split(plain.view(), Splitting { operators: false, comments: false }) else { return Ok(false) };
    for word in &words {
        if hands_over_code(word.view())? {
            return Ok(false);
        }
    }
    let font_file = compiled(&FONT_FILE)?;
    let mut written = Vec::new();
    for value in output_values(&words) {
        if font_file.is_match_text(value.view())? {
            written.push(value);
        }
    }
    if written.is_empty() {
        return Ok(false);
    }
    let mut fonts_written = 0;
    for value in &written {
        if !(compiled(&PLAIN_PATH)?.is_full_match_text(value.view())? && compiled(&FONT_ENDING)?.is_match_text(value.view())?) {
            return Ok(false);
        }
        fonts_written += font_file.find_all_text(value.view())?.len();
    }
    if font_file.find_all_text(plain.view())?.len() != fonts_written {
        return Ok(false);
    }
    let payload = resolve_invocation(&words).payload_path.unwrap_or_else(|| SurrogateText::from(""));
    Ok(!font_file.is_match_text(payload.view())?)
}

/// Tell whether a line runs a font file, or hands Node a file posing as one. Takes the line, the font
/// tools' names and whether a plain call of a font tool, or a line that only writes fonts, is let
/// through. Returns the answer, or why a search stopped.
pub fn may_run_a_font(line: SurrogateStr<'_>, font_tools: &[String], lifts: bool) -> Result<bool, PatternError> {
    if !compiled(&FONT_FILE)?.is_match_text(line)? {
        return runs_a_disguised_asset(line);
    }
    if !lifts {
        return Ok(true);
    }
    let one_call_of_a_font_tool = plain_call(line)?.is_some_and(|words| font_tools.iter().any(|tool| words[0].view().is(tool)));
    Ok(!(one_call_of_a_font_tool || only_writes_fonts(line)?))
}

/// Tell whether a line downloads or decodes code and runs it, names a font file it may run, or
/// carries a known loader. Takes the line, the known-loader check with its corroborators and the font
/// tools' names. Returns the answer, or why a search stopped.
pub fn runs_a_payload(line: SurrogateStr<'_>, loader_check: (&ContentCheck, &Corroborators), font_tools: &[String]) -> Result<bool, PatternError> {
    Ok(runs_downloaded_or_decoded_code(line)? || may_run_a_font(line, font_tools, true)? || loader_check.0.check(line, loader_check.1)?.is_some())
}

/// List the font tools every signature names. Takes the signatures. Returns their names in lower case.
pub fn font_tools_of(signatures: &[Signature]) -> Vec<String> {
    let mut tools = Vec::new();
    for signature in signatures {
        match signature.get("font_tools") {
            Some(Value::List(items)) => tools.extend(items.iter().map(|name| name.display_text().to_lowercase())),
            Some(Value::Text(names)) => tools.extend(names.chars().map(|name| name.to_lowercase().collect::<String>())),
            _ => {}
        }
    }
    tools
}
