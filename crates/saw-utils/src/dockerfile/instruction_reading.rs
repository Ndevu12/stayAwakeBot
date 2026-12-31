//! Reads an instruction's text into its keyword, flags and arguments, by the grammar of each keyword.

use super::arguments::{Arguments, FromArguments, RunArguments, Transfer, UserArguments};
use super::expansion::{expand_word, variable_references};
use super::flags::{Flag, split_flags};
use super::forms::{Form, command_form, path_list};
use super::instruction::Instruction;
use super::mounts::{Mount, mount_from};
use super::notes::ReadProblem;
use super::words::{arg_declarations, blank_separated, pairs};

const KNOWN_KEYWORDS: [&str; 18] = [
    "ADD", "ARG", "CMD", "COPY", "ENTRYPOINT", "ENV", "EXPOSE", "FROM", "HEALTHCHECK", "LABEL", "MAINTAINER", "ONBUILD", "RUN",
    "SHELL", "STOPSIGNAL", "USER", "VOLUME", "WORKDIR",
];

/// Holds what one instruction's reading needs: its lines and the escape character.
#[derive(Clone, Copy)]
pub(crate) struct Place {
    pub line: usize,
    pub end_line: usize,
    pub escape: char,
}

/// Reads one logical line into an instruction. Gives it and the problems met reading it.
pub(crate) fn read_instruction(text: &str, place: Place) -> (Instruction, Vec<ReadProblem>) {
    let trimmed = text.trim();
    let (written_keyword, rest) = trimmed.split_once(char::is_whitespace).unwrap_or((trimmed, ""));
    let keyword = written_keyword.to_ascii_uppercase();
    let (flags, after_flags) = split_flags(rest, place.escape);
    let raw_arguments = after_flags.trim().to_string();
    let mut problems = Vec::new();
    if !KNOWN_KEYWORDS.contains(&keyword.as_str()) {
        problems.push(ReadProblem::UnknownInstruction(written_keyword.to_string()));
    }
    let arguments = arguments_of(&keyword, &flags, &raw_arguments, place, &mut problems);
    let instruction = Instruction {
        keyword,
        line: place.line,
        end_line: place.end_line,
        text: text.to_string(),
        flags,
        raw_arguments,
        arguments,
        heredocs: Vec::new(),
        stage: None,
    };
    (instruction, problems)
}

/// Reads arguments by the grammar of their keyword, adding each problem met.
fn arguments_of(keyword: &str, flags: &[Flag], raw: &str, place: Place, problems: &mut Vec<ReadProblem>) -> Arguments {
    let escape = place.escape;
    let references = |text: &str| variable_references(text, escape);
    let missing = |problems: &mut Vec<ReadProblem>| problems.push(ReadProblem::MissingArguments(keyword.to_string()));
    if raw.is_empty() && !matches!(keyword, "CMD" | "ENTRYPOINT") {
        missing(problems);
    }
    match keyword {
        "FROM" => {
            let from = from_arguments(raw, problems);
            note_bad_substitutions([from.image.as_str()], escape, problems);
            Arguments::From(from)
        }
        "ENV" | "LABEL" => {
            let (read, problem) = pairs(raw, escape, references);
            match problem {
                Some(ReadProblem::MissingArguments(_)) if !raw.is_empty() => missing(problems),
                Some(ReadProblem::PairWithoutEquals(word)) => problems.push(ReadProblem::PairWithoutEquals(word)),
                _ => {}
            }
            note_bad_substitutions(read.iter().flat_map(|pair| [pair.key.as_str(), pair.raw_value.as_str()]), escape, problems);
            Arguments::Pairs(read)
        }
        "ARG" => {
            let declarations = arg_declarations(raw, escape, references);
            note_bad_substitutions(declarations.iter().filter_map(|declaration| declaration.raw_default.as_deref()), escape, problems);
            Arguments::Declarations(declarations)
        }
        "RUN" => Arguments::Run(RunArguments { form: form_or_note(raw, problems), mounts: mounts(flags, problems) }),
        "CMD" | "ENTRYPOINT" | "SHELL" => Arguments::Command(form_or_note(raw, problems)),
        "COPY" | "ADD" => {
            let (paths, exec_form) = match path_list(raw) {
                Ok(read) => {
                    if read.0.len() < 2 && !raw.is_empty() {
                        missing(problems);
                    }
                    read
                }
                Err(problem) => {
                    problems.push(problem);
                    (Vec::new(), true)
                }
            };
            Arguments::Transfer(Transfer::from_paths(paths, exec_form, flags))
        }
        "USER" => {
            note_bad_substitutions([raw], escape, problems);
            Arguments::User(UserArguments::parse(raw))
        }
        "EXPOSE" => Arguments::List(blank_separated(raw)),
        "VOLUME" => Arguments::List(path_list(raw).map(|(paths, _)| paths).unwrap_or_else(|problem| {
            problems.push(problem);
            Vec::new()
        })),
        "ONBUILD" if raw.split_whitespace().next().is_some_and(|deferred| deferred.eq_ignore_ascii_case("ONBUILD")) => {
            problems.push(ReadProblem::ChainedOnBuild);
            Arguments::Text(raw.to_string())
        }
        "ONBUILD" if !raw.is_empty() => {
            let (deferred, deferred_problems) = read_instruction(raw, place);
            problems.extend(deferred_problems);
            Arguments::OnBuild(Box::new(deferred))
        }
        _ => Arguments::Text(raw.to_string()),
    }
}

/// Adds a problem for each word holding a `${…}` reference that is not written the way Docker
/// writes one.
fn note_bad_substitutions<'w>(words: impl IntoIterator<Item = &'w str>, escape: char, problems: &mut Vec<ReadProblem>) {
    for word in words {
        if !expand_word(word, escape, &|_| None).malformed.is_empty() {
            problems.push(ReadProblem::BadSubstitution(word.to_string()));
        }
    }
}

/// Reads `FROM image [AS name]`, adding a problem when its words are neither form.
fn from_arguments(raw: &str, problems: &mut Vec<ReadProblem>) -> FromArguments {
    let words = blank_separated(raw);
    let stage_name = match words.as_slice() {
        [_] | [] => None,
        [_, as_word, name] if as_word.eq_ignore_ascii_case("as") => Some(name.to_ascii_lowercase()),
        _ => {
            problems.push(ReadProblem::UnreadableFrom);
            None
        }
    };
    FromArguments { image: words.first().cloned().unwrap_or_default(), stage_name }
}

/// Reads a command in exec or shell form, keeping the text as shell form when the array is unreadable.
fn form_or_note(raw: &str, problems: &mut Vec<ReadProblem>) -> Form {
    command_form(raw).unwrap_or_else(|problem| {
        problems.push(problem);
        Form::Shell(raw.to_string())
    })
}

/// Reads each `--mount` flag, adding a problem for each one that does not read.
fn mounts(flags: &[Flag], problems: &mut Vec<ReadProblem>) -> Vec<Mount> {
    let mut read = Vec::new();
    for flag in flags.iter().filter(|flag| flag.name == "mount") {
        let value = flag.value.as_deref().unwrap_or_default();
        match mount_from(value).filter(|_| flag.value.is_some()) {
            Some(mount) => read.push(mount),
            None => problems.push(ReadProblem::UnreadableMount(value.to_string())),
        }
    }
    read
}
