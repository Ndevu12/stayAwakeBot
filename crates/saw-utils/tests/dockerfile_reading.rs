//! Dockerfiles read into their directives, comments, continued lines, heredocs, command forms and
//! notes for what does not read.

use saw_utils::dockerfile::{Arguments, Form, ReadProblem, read_dockerfile};

fn problems(text: &str) -> Vec<ReadProblem> {
    read_dockerfile(text).notes.into_iter().map(|note| note.problem).collect()
}

#[test]
fn each_instruction_keeps_its_keyword_arguments_and_first_line() {
    let read = read_dockerfile("from alpine:3.20\n\n  workdir /app\nCMD [\"run\"]\n");
    let shapes: Vec<(&str, &str, usize)> =
        read.instructions.iter().map(|instruction| (instruction.keyword.as_str(), instruction.raw_arguments.as_str(), instruction.line)).collect();
    assert_eq!(shapes, [("FROM", "alpine:3.20", 1), ("WORKDIR", "/app", 3), ("CMD", "[\"run\"]", 4)]);
    assert!(read.notes.is_empty());
}

#[test]
fn a_trailing_backslash_joins_lines_past_comments_and_blank_lines() {
    let read = read_dockerfile("RUN apt-get update && \\\n    # a note\n\n    apt-get install -y curl \\  \n    && echo ok\nENV A=1\n");
    let run = &read.instructions[0];
    assert_eq!(run.raw_arguments, "apt-get update &&     apt-get install -y curl     && echo ok");
    assert_eq!((run.line, run.end_line), (1, 5));
    assert_eq!(read.instructions[1].line, 6);
    assert_eq!(read.comments.iter().map(|comment| (comment.text.as_str(), comment.line)).collect::<Vec<_>>(), [("a note", 2)]);
}

#[test]
fn the_escape_directive_makes_the_backtick_continue_lines() {
    let read = read_dockerfile("# escape=`\nFROM mcr.microsoft.com/windows/servercore\nRUN dir c:\\ `\n    && echo done\n");
    assert_eq!(read.escape, '`');
    assert_eq!(read.directive("escape"), Some("`"));
    assert_eq!(read.instructions[1].raw_arguments, "dir c:\\     && echo done");
}

#[test]
fn directives_are_read_only_before_the_first_other_line() {
    let read = read_dockerfile("# syntax=docker/dockerfile:1\n#  CHECK = skip=all\n\n# escape=`\nFROM alpine\n");
    assert_eq!(read.directive("syntax"), Some("docker/dockerfile:1"));
    assert_eq!(read.directive("check"), Some("skip=all"));
    assert_eq!(read.escape, '\\');
    assert_eq!(read.comments[0].text, "escape=`");
}

#[test]
fn a_repeated_directive_and_an_unknown_escape_are_noted() {
    assert_eq!(
        problems("# escape=x\n# syntax=a\n# syntax=b\nFROM alpine\n"),
        [ReadProblem::UnknownEscapeCharacter("x".into()), ReadProblem::RepeatedDirective("syntax".into())]
    );
    assert_eq!(read_dockerfile("# escape=x\nFROM alpine\n").escape, '\\');
}

#[test]
fn a_run_heredoc_keeps_its_body_and_the_lines_after_it_read_on() {
    let read = read_dockerfile("FROM alpine\nRUN <<EOF\nset -e\n# not a comment\necho hi\nEOF\nUSER app\n");
    let run = &read.instructions[1];
    assert_eq!(run.heredocs.len(), 1);
    assert_eq!(run.heredocs[0].delimiter, "EOF");
    assert_eq!(run.heredocs[0].body, "set -e\n# not a comment\necho hi\n");
    assert!(run.heredocs[0].expands);
    assert_eq!((run.heredocs[0].line, run.end_line), (3, 6));
    assert!(read.comments.is_empty());
    assert_eq!(read.instructions[2].keyword, "USER");
}

#[test]
fn copy_heredocs_quoted_tab_stripped_and_several_on_one_line_read() {
    let read = read_dockerfile("FROM alpine\nCOPY <<-\"EOT\" /run.sh\n\techo $HOME\n\tEOT\nRUN <<A cat > a && 3<<B cat > b\none\nA\ntwo\nB\n");
    let copy = &read.instructions[1];
    let Arguments::Transfer(transfer) = &copy.arguments else { panic!("COPY reads as a transfer") };
    assert_eq!((transfer.sources.as_slice(), transfer.destination.as_deref()), (&["<<-\"EOT\"".to_string()][..], Some("/run.sh")));
    let heredoc = &copy.heredocs[0];
    assert!(heredoc.strips_tabs && !heredoc.expands);
    assert_eq!((heredoc.body.as_str(), heredoc.content().as_str()), ("\techo $HOME\n", "echo $HOME\n"));
    let run = &read.instructions[2];
    let bodies: Vec<(&str, Option<u32>, &str)> =
        run.heredocs.iter().map(|heredoc| (heredoc.delimiter.as_str(), heredoc.descriptor, heredoc.body.as_str())).collect();
    assert_eq!(bodies, [("A", None, "one\n"), ("B", Some(3), "two\n")]);
    assert!(read.notes.is_empty());
}

#[test]
fn an_unterminated_heredoc_keeps_the_rest_of_the_file_as_its_body() {
    let read = read_dockerfile("FROM alpine\nRUN <<EOF\necho hi\nUSER root\n");
    assert_eq!(read.instructions.len(), 2);
    assert_eq!(read.instructions[1].heredocs[0].body, "echo hi\nUSER root\n");
    assert_eq!(read.notes[0].problem, ReadProblem::UnterminatedHeredoc("EOF".into()));
}

#[test]
fn exec_form_heredoc_markers_and_mid_word_markers_open_no_heredoc() {
    let read = read_dockerfile("FROM alpine\nRUN [\"sh\", \"-c\", \"cat <<EOF\"]\nRUN cat<<EOF\nUSER app\n");
    assert!(read.instructions.iter().all(|instruction| instruction.heredocs.is_empty()));
    assert_eq!(read.instructions[3].keyword, "USER");
}

#[test]
fn json_arrays_read_as_exec_form_and_anything_else_as_shell_form() {
    let read = read_dockerfile("FROM alpine\nENTRYPOINT [\"/bin/app\", \"--port\", \"80\"]\nCMD [not json]\nRUN [\"a\", 1]\n");
    let forms: Vec<&Arguments> = read.instructions[1..].iter().map(|instruction| &instruction.arguments).collect();
    assert_eq!(forms[0], &Arguments::Command(Form::Exec(vec!["/bin/app".into(), "--port".into(), "80".into()])));
    assert_eq!(forms[1], &Arguments::Command(Form::Shell("[not json]".into())));
    assert_eq!(read.notes[0].problem, ReadProblem::ExecFormHoldsNonText);
    assert_eq!(read.notes[0].line, 4);
}

#[test]
fn windows_line_endings_read_as_unix_ones() {
    let unix = "# syntax=docker/dockerfile:1\nFROM alpine AS base\nRUN echo a \\\n  && echo b\nCOPY <<EOF /x\nbody\nEOF\nUSER app\n";
    let windows = read_dockerfile(&unix.replace('\n', "\r\n"));
    let unix = read_dockerfile(unix);
    assert_eq!(windows.instructions, unix.instructions);
    assert_eq!(windows.directives, unix.directives);
    assert_eq!(windows.instructions[2].heredocs[0].body, "body\n");
}

#[test]
fn a_byte_order_mark_and_a_last_line_without_a_line_end_read() {
    let read = read_dockerfile("\u{feff}# syntax=x\nFROM alpine\nUSER app");
    assert_eq!(read.directive("syntax"), Some("x"));
    assert_eq!(read.instructions.last().map(|instruction| instruction.raw_arguments.as_str()), Some("app"));
}

#[test]
fn malformed_instructions_are_noted_and_kept() {
    let found = problems("RUN echo early\nFROM\nFROM alpine AS\nFROM alpine\nFROBNICATE x\nENV A=1 B\nRUN\nRUN --mount echo\nENV LONELY\nONBUILD ONBUILD RUN x\n");
    assert_eq!(
        found,
        [
            ReadProblem::MissingArguments("FROM".into()),
            ReadProblem::UnreadableFrom,
            ReadProblem::UnknownInstruction("FROBNICATE".into()),
            ReadProblem::PairWithoutEquals("B".into()),
            ReadProblem::MissingArguments("RUN".into()),
            ReadProblem::UnreadableMount(String::new()),
            ReadProblem::MissingArguments("ENV".into()),
            ReadProblem::ChainedOnBuild,
            ReadProblem::OutsideAnyStage("RUN".into()),
        ]
    );
}

#[test]
fn deeply_nested_text_reads_without_exhausting_the_stack() {
    let nested = format!("FROM alpine\nENV A={}x{}\nONBUILD {}RUN x\nRUN {}\n", "${A:-".repeat(50_000), "}".repeat(50_000), "ONBUILD ".repeat(50_000), "[".repeat(50_000));
    let read = read_dockerfile(&nested);
    assert_eq!(read.instructions.len(), 4);
    assert_eq!(read.variables_before(2).value("A"), Some(""));
    assert!(read.expand_at(2, "${B:-$A}").referenced.contains(&"B".to_string()));
}

#[test]
fn arbitrary_text_reads_without_panicking() {
    for text in ["", "\\", "\n\n\\\n", "FROM ${", "ENV a=\"unclosed", "RUN <<", "COPY <<\"EOF", "# escape=`\n`", "USER :", "ARG =", "FROM a@b:c/d"] {
        let read = read_dockerfile(text);
        assert!(read.instructions.len() <= 1, "{text:?}");
        for index in 0..read.instructions.len() {
            read.variables_before(index);
        }
    }
}
