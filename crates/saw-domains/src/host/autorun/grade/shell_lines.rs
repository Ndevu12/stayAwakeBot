//! Finds the command positions of a shell script: the text after each separator that separates
//! commands, past quoting, comments, arithmetic, heredoc bodies and `case` labels.

use std::sync::LazyLock;

use saw_utils::characters::is_space;
use saw_utils::patterns::{Pattern, PatternError};

use super::words::{strip_assignments, text_of};
use saw_utils::patterns::compiled;
use saw_utils::program_text::stripped;

/// The most characters of a script read for its command positions.
pub const MAX_SHELL_SCRIPT: usize = 64 * 1024;
const MAX_SUBSTITUTION_DEPTH: usize = 8;
const OPENS_A_COMMAND: [&str; 10] = ["do", "then", "else", "elif", "eval", "{", "(", "!", "time", "trap"];

static HEREDOC_START: LazyLock<Result<Pattern, PatternError>> =
    LazyLock::new(|| Pattern::new(r#"<<-?[ \t]{0,8}(?:'([^'\n]{1,64})'|"([^"\n]{1,64})"|\\?([A-Za-z_][\w.-]{0,63}))"#));
static ARITHMETIC: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"\$?\(\("));
static CASE_OPENS: LazyLock<Result<Pattern, PatternError>> = LazyLock::new(|| Pattern::new(r"(?:^|\s)case\s[^;&|]{0,256}\sin$"));

/// Where a match ends, in characters, and the text of each of its groups.
type MatchEnd = (usize, Vec<Option<String>>);

/// A script held by character, with the byte offset of each character for pattern searches.
struct Script {
    chars: Vec<char>,
    offsets: Vec<usize>,
    text: String,
}

impl Script {
    fn new(text: String) -> Script {
        let mut offsets: Vec<usize> = text.char_indices().map(|(at, _)| at).collect();
        offsets.push(text.len());
        Script { chars: text.chars().collect(), offsets, text }
    }

    fn slice(&self, from: usize, to: usize) -> String {
        let to = to.min(self.chars.len());
        if from >= to { String::new() } else { self.chars[from..to].iter().collect() }
    }

    fn holds_at(&self, at: usize, wanted: &str) -> bool {
        wanted.chars().enumerate().all(|(n, ch)| self.chars.get(at + n) == Some(&ch))
    }

    fn match_end(&self, pattern: &Pattern, at: usize) -> Result<Option<MatchEnd>, PatternError> {
        let Some(found) = pattern.match_at(&self.text, self.offsets[at])? else { return Ok(None) };
        let end = self.offsets.partition_point(|offset| *offset < found.end());
        let groups = (1..=pattern.group_count()).map(|n| found.group(n).map(str::to_string)).collect();
        Ok(Some((end, groups)))
    }
}

/// List the command positions of a shell script. Takes the script. Returns the text at each command
/// position, the bodies of command substitutions read as scripts of their own.
pub fn shell_command_lines(script: &str) -> Result<Vec<String>, PatternError> {
    command_lines_at_depth(script, 0)
}

fn command_lines_at_depth(script: &str, nesting: usize) -> Result<Vec<String>, PatternError> {
    let mut out = Vec::new();
    let capped: String = script.chars().take(MAX_SHELL_SCRIPT).collect();
    let text = Script::new(capped.replace("\\\n", ""));
    let (heredoc, arithmetic, case_opens) = (compiled(&HEREDOC_START)?, compiled(&ARITHMETIC)?, compiled(&CASE_OPENS)?);
    let n = text.chars.len();
    let (mut i, mut start, mut depth, mut quote) = (0usize, 0usize, 0usize, None::<char>);
    let mut pending_heredocs: Vec<String> = Vec::new();
    let (mut in_case, mut in_pattern) = (false, false);
    while i < n {
        let ch = text.chars[i];
        if let Some(open) = quote {
            if ch == '\\' && open == '"' {
                i += 2;
                continue;
            }
            if ch == open {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '\\' {
            i += 2;
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            i += 1;
            continue;
        }
        if ch == '#' && (i == 0 || " \t\n;&|".contains(text.chars[i - 1])) {
            match text.chars[i..].iter().position(|c| *c == '\n') {
                Some(at) => i += at,
                None => break,
            }
            continue;
        }
        if let Some((end, _)) = text.match_end(arithmetic, i)? {
            i = skip_arithmetic(&text.chars, end);
            continue;
        }
        if let Some((end, groups)) = text.match_end(heredoc, i)? {
            pending_heredocs.push(groups.into_iter().flatten().find(|g| !g.is_empty()).unwrap_or_default());
            i = end;
            continue;
        }
        if ch == '\n' && !pending_heredocs.is_empty() {
            if let Some(past) = skip_heredoc_bodies(&text, i + 1, &mut pending_heredocs) {
                i = past;
                start = past;
                continue;
            }
            pending_heredocs.clear();
        }
        if ch == '(' || ch == '[' {
            depth += 1;
        } else if ch == ')' || ch == ']' {
            if depth > 0 {
                depth -= 1;
            } else if ch == ')' {
                start = i + 1;
                in_pattern = false;
            }
        }
        let mut separator = if in_pattern { "\n;&" } else { "\n;&|" };
        if ch == '|' && text.chars[..i].iter().rev().find(|c| !is_space(**c)) == Some(&'>') {
            separator = "\n;&";
        }
        let brace = ch == '{' && !text.holds_at(i, "{{") && (i == 0 || text.chars[i - 1] != '$');
        if depth == 0 && (separator.contains(ch) || brace) {
            let chunk = text.slice(start, i);
            emit(&mut out, &chunk, nesting)?;
            let opens_case = case_opens.is_match(&chunk)?;
            if opens_case {
                in_case = true;
            } else if in_case && stripped(&chunk) == "esac" {
                in_case = false;
            }
            if in_case && (opens_case || text.holds_at(i, ";;")) {
                in_pattern = true;
            }
            start = i + 1;
        }
        i += 1;
    }
    emit(&mut out, &text.slice(start, n), nesting)?;
    Ok(out)
}

/// Record a command position, past any assignment prefix and any keyword that only introduces one,
/// and the bodies of its command substitutions, which run even inside an assignment.
fn emit(out: &mut Vec<String>, chunk: &str, nesting: usize) -> Result<(), PatternError> {
    let chunk = stripped(chunk).trim_start_matches(['&', '|', ';']);
    for body in substitutions(chunk) {
        if stripped(&body).is_empty() || body == chunk {
            continue;
        }
        if nesting < MAX_SUBSTITUTION_DEPTH {
            out.extend(command_lines_at_depth(&body, nesting + 1)?);
        } else {
            step_past_keywords(out, &body);
        }
    }
    step_past_keywords(out, chunk);
    Ok(())
}

/// Append a command position, and again past each keyword or assignment that only introduces one.
fn step_past_keywords(out: &mut Vec<String>, chunk: &str) {
    let mut piece = strip_assignments(stripped(chunk));
    while !piece.is_empty() {
        out.push(piece.clone());
        let (head, rest) = piece.split_once(' ').unwrap_or((piece.as_str(), ""));
        if !OPENS_A_COMMAND.contains(&head) || stripped(rest).is_empty() {
            return;
        }
        piece = strip_assignments(stripped(rest));
    }
}

/// List the bodies of the `$(…)`, `<(…)`, `>(…)` and backtick substitutions in a text. Takes the
/// text. Returns each body.
fn substitutions(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let (mut bodies, mut i) = (Vec::new(), 0usize);
    while i < chars.len() {
        if chars.get(i + 1) == Some(&'(') && matches!(chars[i], '$' | '<' | '>') {
            let (mut depth, mut j) = (1i64, i + 2);
            while j < chars.len() && depth != 0 {
                depth += i64::from(chars[j] == '(') - i64::from(chars[j] == ')');
                j += 1;
            }
            bodies.push(text_of(&chars, i + 2, j - 1));
            i = j;
        } else if chars[i] == '`' {
            let Some(at) = chars[i + 1..].iter().position(|c| *c == '`') else { break };
            let j = i + 1 + at;
            bodies.push(text_of(&chars, i + 1, j));
            i = j + 1;
        } else {
            i += 1;
        }
    }
    bodies
}

/// Step past a `$((…))` or `((…))` expansion, whose text is a value. Takes the characters and the
/// position after its opening. Returns the position after its close.
fn skip_arithmetic(chars: &[char], mut i: usize) -> usize {
    let mut depth = 2i64;
    while i < chars.len() && depth != 0 {
        depth += i64::from(chars[i] == '(') - i64::from(chars[i] == ')');
        i += 1;
    }
    i
}

/// Step past the bodies of every heredoc opened on the line just ended, which are data. Takes the
/// script, the start of the next line and the delimiters. Returns the position past the last body,
/// or None for a delimiter that never appears.
fn skip_heredoc_bodies(text: &Script, mut i: usize, delimiters: &mut Vec<String>) -> Option<usize> {
    let mut pending: Vec<String> = delimiters.clone();
    while !pending.is_empty() {
        let end = text.chars[i.min(text.chars.len())..].iter().position(|c| *c == '\n').map(|at| at + i);
        let line = text.slice(i, end.unwrap_or(text.chars.len()));
        if stripped(&line) == pending[0] {
            pending.remove(0);
        }
        let end = end?;
        i = end + 1;
    }
    delimiters.clear();
    Some(i)
}
