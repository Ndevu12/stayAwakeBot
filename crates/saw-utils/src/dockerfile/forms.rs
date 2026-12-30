//! The two forms a command or a list of paths is written in: a JSON array (exec form) or plain
//! text (shell form).

use super::notes::ReadProblem;
use super::words::blank_separated;
use crate::data_value::Value;
use crate::json::reading::loads;

/// Holds a command as written: a JSON array of words, or one line of shell text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Form {
    Exec(Vec<String>),
    Shell(String),
}

impl Form {
    /// Gives whether the command is written in exec form, a JSON array.
    pub fn is_exec(&self) -> bool {
        matches!(self, Form::Exec(_))
    }
}

/// Reads text that starts with `[` into the words of a JSON array of text. Gives none for text that
/// is not JSON, or the problem for an array holding something other than text.
fn exec_words(text: &str) -> Option<Result<Vec<String>, ReadProblem>> {
    if !text.starts_with('[') {
        return None;
    }
    let Ok(Value::List(items)) = loads(text) else { return None };
    let words: Option<Vec<String>> = items.iter().map(|item| item.as_text_replacing_surrogates()).collect();
    Some(words.ok_or(ReadProblem::ExecFormHoldsNonText))
}

/// Reads a command in exec or shell form.
pub(crate) fn command_form(text: &str) -> Result<Form, ReadProblem> {
    match exec_words(text) {
        Some(words) => words.map(Form::Exec),
        None => Ok(Form::Shell(text.to_string())),
    }
}

/// Reads a list of paths written in JSON array form or blank-separated.
pub(crate) fn path_list(text: &str) -> Result<(Vec<String>, bool), ReadProblem> {
    match exec_words(text) {
        Some(words) => words.map(|words| (words, true)),
        None => Ok((blank_separated(text), false)),
    }
}
