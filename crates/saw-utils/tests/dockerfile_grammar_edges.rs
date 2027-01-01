//! Dockerfile grammar edges: escapes in flags and at line ends, quoting in heredoc markers, empty or
//! unreadable path arrays, and the characters a variable name may hold.

use saw_utils::dockerfile::{Arguments, Form, ReadProblem, expand_word, read_dockerfile};

#[test]
fn flags_read_with_the_backtick_escape() {
    let read = read_dockerfile("# escape=`\nFROM alpine\nRUN --mount=type=cache,target=/cache/my` cache --mount=type=bind,source=c:\\src true\n");
    let Arguments::Run(run) = &read.instructions[1].arguments else { panic!("RUN reads as a run") };
    assert_eq!(run.mounts[0].option("target"), Some("/cache/my cache"));
    assert_eq!(run.mounts[1].option("source"), Some("c:\\src"));
    assert_eq!(run.form, Form::Shell("true".into()));
}

#[test]
fn a_quote_inside_a_word_keeps_heredoc_markers_quoted() {
    let read = read_dockerfile("FROM alpine\nRUN echo a\"b <<EOF c\"\nUSER app\nRUN cat <<E\"OF\"\nbody\nEOF\n");
    assert!(read.instructions[1].heredocs.is_empty());
    assert_eq!(read.instructions[2].keyword, "USER");
    let marker = &read.instructions[3].heredocs[0];
    assert_eq!((marker.delimiter.as_str(), marker.expands, marker.body.as_str()), ("EOF", false, "body\n"));
}

#[test]
fn an_escaped_quote_belongs_to_the_delimiter() {
    let read = read_dockerfile("FROM alpine\nRUN <<E\\\"OF\nbody\nE\"OF\n");
    let marker = &read.instructions[1].heredocs[0];
    assert_eq!((marker.delimiter.as_str(), marker.expands, marker.body.as_str()), ("E\"OF", true, "body\n"));
    assert!(read.notes.is_empty());
}

#[test]
fn an_escaped_quote_inside_a_double_quoted_delimiter_reads() {
    let read = read_dockerfile("FROM alpine\nRUN <<\"E\\\"OF\"\nbody\nE\"OF\n");
    let marker = &read.instructions[1].heredocs[0];
    assert_eq!((marker.delimiter.as_str(), marker.expands, marker.body.as_str()), ("E\"OF", false, "body\n"));
    assert!(read.notes.is_empty());
}

#[test]
fn an_empty_transfer_array_is_noted_as_missing_arguments() {
    let read = read_dockerfile("FROM alpine\nCOPY []\nADD [\"only\"]\n");
    let found: Vec<&ReadProblem> = read.notes.iter().map(|note| &note.problem).collect();
    assert_eq!(found, [&ReadProblem::MissingArguments("COPY".into()), &ReadProblem::MissingArguments("ADD".into())]);
}

#[test]
fn an_unreadable_volume_array_is_noted() {
    let read = read_dockerfile("FROM alpine\nVOLUME [\"/data\", 1]\n");
    assert_eq!(read.notes.iter().map(|note| (note.line, &note.problem)).collect::<Vec<_>>(), [(2, &ReadProblem::ExecFormHoldsNonText)]);
}

#[test]
fn a_doubled_escape_at_the_end_does_not_continue_the_line() {
    let read = read_dockerfile("FROM alpine\nRUN echo value\\\\\nUSER root\n");
    assert_eq!(read.instructions[1].raw_arguments, "echo value\\\\");
    assert_eq!(read.instructions[2].keyword, "USER");
    let backtick = read_dockerfile("# escape=`\nFROM alpine\nRUN echo ``\nUSER root\nRUN a `\n  b\n");
    assert_eq!(backtick.instructions[2].keyword, "USER");
    assert_eq!(backtick.instructions[3].raw_arguments, "a   b");
}

#[test]
fn variable_names_end_at_characters_that_are_not_letters_or_decimal_digits() {
    let lookup = |name: &str| (name == "SET").then_some("value");
    assert_eq!(expand_word("$SET²", '\\', &lookup).text, "value²");
    let arabic_digit = expand_word("$SET\u{663}", '\\', &lookup);
    assert_eq!((arabic_digit.text.as_str(), arabic_digit.unresolved.as_slice()), ("", &["SET\u{663}".to_string()][..]));
    assert_eq!(expand_word("$\u{663}9x", '\\', &|name| (name == "\u{663}9").then_some("n")).text, "nx");
}

#[test]
fn an_empty_heredoc_delimiter_opens_no_heredoc() {
    for line in ["RUN <<''", "RUN <<\"\"", "COPY <<'' /x"] {
        let read = read_dockerfile(&format!("FROM alpine\n{line}\nUSER app\n"));
        assert!(read.instructions[1].heredocs.is_empty(), "{line}");
        assert_eq!(read.instructions[2].keyword, "USER", "{line}");
    }
}

#[test]
fn blanks_right_after_the_heredoc_operator_stay_in_the_marker() {
    let read = read_dockerfile("FROM alpine\nRUN <<  EOF cat\nFROM scratch\nEOF\n");
    assert_eq!(read.stages.len(), 1);
    assert_eq!((read.instructions[1].heredocs[0].delimiter.as_str(), read.instructions[1].heredocs[0].body.as_str()), ("EOF", "FROM scratch\n"));
    let dash_then_blank = read_dockerfile("FROM alpine\nRUN <<- EOF\nUSER app\n");
    assert!(dash_then_blank.instructions[1].heredocs.is_empty());
    assert_eq!(dash_then_blank.instructions[2].keyword, "USER");
}

#[test]
fn bad_substitutions_are_noted_and_unset_references_are_not() {
    let read = read_dockerfile("ARG A=${MISSING\nFROM alpine:${TAG\nENV B=${C:} ${}=x\nUSER ${U!x}\nLABEL ok=${MISSING}\n");
    let found: Vec<(usize, &ReadProblem)> = read.notes.iter().map(|note| (note.line, &note.problem)).collect();
    assert_eq!(
        found,
        [
            (1, &ReadProblem::BadSubstitution("${MISSING".into())),
            (2, &ReadProblem::BadSubstitution("alpine:${TAG".into())),
            (3, &ReadProblem::BadSubstitution("${C:}".into())),
            (3, &ReadProblem::BadSubstitution("${}".into())),
            (4, &ReadProblem::BadSubstitution("${U!x}".into())),
        ]
    );
    let valid = read_dockerfile("ARG E=${MISSING}\nFROM alpine:${TAG:-1}\nENV F=${G#x} H=${I:?msg} J=${K-d}${L+a}\nUSER $U\n");
    assert!(valid.notes.is_empty(), "{:?}", valid.notes);
}

/// Gives the keyword of each instruction read.
fn keywords(dockerfile: &str) -> Vec<String> {
    read_dockerfile(dockerfile).instructions.iter().map(|instruction| instruction.keyword.clone()).collect()
}

#[test]
fn a_heredoc_marker_inside_a_reference_within_double_quotes_opens_no_heredoc() {
    let read = read_dockerfile("FROM alpine\nRUN echo \"${X:-\"a <<EOF b\"}\"\nUSER root\nCMD app\n");
    assert!(read.instructions[1].heredocs.is_empty());
    assert_eq!(keywords("FROM alpine\nRUN echo \"${X:-\"a <<EOF b\"}\"\nUSER root\nCMD app\n"), ["FROM", "RUN", "USER", "CMD"]);
}

#[test]
fn a_reference_left_open_or_written_badly_opens_no_heredoc() {
    for (n, line) in ["RUN <<EOF ${", "RUN <<EOF \"${X:-a\"", "RUN <<EOF ${X!y}", "RUN <<EOF ${:x}"].iter().enumerate() {
        assert_eq!(keywords(&format!("FROM alpine\n{line}\nUSER root\n")), ["FROM", "RUN", "USER"], "case {n}");
    }
}

#[test]
fn a_heredoc_marker_inside_an_unquoted_reference_opens_one_as_its_blanks_split_it() {
    let read = read_dockerfile("FROM alpine\nRUN echo ${X:-\"a <<EOF b\"}\nbody\nEOF\nUSER app\n");
    let marker = &read.instructions[1].heredocs[0];
    assert_eq!((marker.delimiter.as_str(), marker.body.as_str()), ("EOF", "body\n"));
    assert_eq!(read.instructions[2].keyword, "USER");
}

#[test]
fn a_reference_with_a_fallback_drops_the_heredoc_operator_written_before_it() {
    assert_eq!(keywords("FROM alpine\nRUN cat <<${X:-EOF}\nUSER root\n"), ["FROM", "RUN", "USER"]);
    let plain = read_dockerfile("FROM alpine\nRUN cat <<${X}\nbody\n${X}\nUSER app\n");
    assert_eq!(plain.instructions[1].heredocs[0].delimiter, "${X}");
}

#[test]
fn a_form_feed_around_a_directive_reads_as_a_blank() {
    for (n, directive) in ["#\u{c}escape=`", "# escape\u{c}=`", "# escape=\u{c}`", "# escape=`\u{c}"].iter().enumerate() {
        let read = read_dockerfile(&format!("{directive}\nFROM alpine\nUSER app\nRUN echo `\nUSER root\n"));
        assert_eq!((read.escape, read.instructions.len()), ('`', 3), "case {n}");
    }
}
