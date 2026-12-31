//! Reads a Dockerfile's text into its directives, comments, instructions, heredocs and stages.

use super::Dockerfile;
use super::arguments::Arguments;
use super::heredoc::{Heredoc, heredoc_markers};
use super::instruction::Instruction;
use super::instruction_reading::{Place, read_instruction};
use super::lines::LineCursor;
use super::notes::{ReadNote, ReadProblem};
use super::stages::assign_stages;

/// Reads a Dockerfile's text. Gives everything that reads, with a note for each part that does not.
pub fn read_dockerfile(text: &str) -> Dockerfile {
    let mut notes = Vec::new();
    let mut cursor = LineCursor::new(text);
    let directives = cursor.read_directives(&mut notes);
    let escape = cursor.escape();
    let mut instructions = Vec::new();
    while let Some(logical) = cursor.next_logical() {
        let place = Place { line: logical.line, end_line: logical.end_line, escape };
        let (mut instruction, problems) = read_instruction(&logical.text, place);
        notes.extend(problems.into_iter().map(|problem| ReadNote::at(logical.line, problem)));
        if opens_heredocs(&instruction) {
            for marker in heredoc_markers(&logical.text) {
                let read = cursor.heredoc_body(&marker.delimiter, marker.strips_tabs);
                if !read.terminated {
                    notes.push(ReadNote::at(logical.line, ReadProblem::UnterminatedHeredoc(marker.delimiter.clone())));
                }
                let heredoc = Heredoc {
                    delimiter: marker.delimiter,
                    expands: marker.expands,
                    strips_tabs: marker.strips_tabs,
                    descriptor: marker.descriptor,
                    body: read.body,
                    line: read.line,
                };
                instruction.heredocs.push(heredoc);
                instruction.end_line = cursor.last_line();
            }
        }
        instructions.push(instruction);
    }
    let stages = assign_stages(&mut instructions, escape, &mut notes);
    Dockerfile { escape, directives, comments: cursor.comments, instructions, stages, notes }
}

/// Gives whether an instruction may open heredocs: `RUN`, `COPY` or `ADD` in shell form, also
/// deferred by `ONBUILD`.
fn opens_heredocs(instruction: &Instruction) -> bool {
    match &instruction.arguments {
        Arguments::Run(run) => !run.form.is_exec(),
        Arguments::Transfer(transfer) => !transfer.exec_form,
        Arguments::OnBuild(deferred) => opens_heredocs(deferred),
        _ => false,
    }
}
