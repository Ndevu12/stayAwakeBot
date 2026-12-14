//! Renders a command's help as Python's argparse prints it.

mod names;
mod usage;

use crate::command_line::{help_option, Command, Opt};
use crate::text_wrap;
use names::{option_invocation, positional_name};
use usage::usage;

const INDENT: usize = 2;
const MAX_HELP_POSITION: usize = 24;

/// Render a command's help. Takes the command, its program name as usage shows it, and the
/// terminal's columns. Returns the help text.
pub fn render(command: &Command, prog: &str, columns: usize) -> String {
    let width = columns.saturating_sub(2);
    let options: Vec<Opt> = std::iter::once(help_option()).chain(command.options.iter().cloned()).filter(|option| !option.hidden).collect();
    let mut blocks = vec![usage(command, &options, prog, width)];
    if !command.description.is_empty() {
        blocks.push(format!("{}\n\n", text_wrap::fill(&normalized(command.description), width.max(11), "", "")));
    }
    let positional_rows = positional_rows(command);
    let option_rows: Vec<Row> = options.iter().map(|option| Row { invocation: option_invocation(option), help: option.help, indent: INDENT }).collect();
    let longest = positional_rows.iter().chain(&option_rows).map(|row| row.invocation.chars().count() + row.indent).max().unwrap_or(0);
    let help_position = (longest + 2).min(MAX_HELP_POSITION.min(width.saturating_sub(20).max(INDENT * 2)));
    blocks.push(section("positional arguments", &positional_rows, help_position, width));
    blocks.push(section("options", &option_rows, help_position, width));
    if !command.examples.is_empty() {
        blocks.push(format!("{}\n\n", examples(command.examples)));
    }
    let mut help = blocks.concat();
    while help.contains("\n\n\n") {
        help = help.replace("\n\n\n", "\n\n");
    }
    format!("{}\n", help.trim_matches('\n'))
}

/// Render a command's usage as argparse prints it before refusing a command line. Takes the
/// command, its program name as usage shows it, and the terminal's columns. Returns the usage.
pub fn usage_text(command: &Command, prog: &str, columns: usize) -> String {
    let options: Vec<Opt> = std::iter::once(help_option()).chain(command.options.iter().cloned()).filter(|option| !option.hidden).collect();
    format!("{}\n", usage(command, &options, prog, columns.saturating_sub(2)).trim_end_matches('\n'))
}

/// Render a command's examples block. Takes the invocations, each with what it is for. Returns the
/// block.
pub fn examples(examples: &[(&str, &str)]) -> String {
    let column = examples.iter().map(|(invocation, _)| invocation.chars().count()).max().unwrap_or(0);
    let lines: Vec<String> = examples
        .iter()
        .map(|(invocation, note)| if note.is_empty() { format!("  {invocation}") } else { format!("  {invocation:<column$}   # {note}") })
        .collect();
    format!("examples:\n{}", lines.join("\n"))
}

fn normalized(text: &str) -> String {
    text.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
}

struct Row {
    invocation: String,
    help: &'static str,
    indent: usize,
}

fn positional_rows(command: &Command) -> Vec<Row> {
    let mut rows: Vec<Row> = command.positionals.iter().map(|positional| Row { invocation: positional_name(positional), help: positional.help, indent: INDENT }).collect();
    if !command.subcommands.is_empty() {
        rows.push(Row { invocation: command.subcommand_metavar.to_string(), help: "", indent: INDENT });
        for sub in &command.subcommands {
            let Some(help) = sub.help else { continue };
            let invocation = if sub.aliases.is_empty() { sub.name.to_string() } else { format!("{} ({})", sub.name, sub.aliases.join(", ")) };
            rows.push(Row { invocation, help, indent: INDENT * 2 });
        }
    }
    rows
}

fn section(heading: &str, rows: &[Row], help_position: usize, width: usize) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let help_width = width.saturating_sub(help_position).max(11);
    let mut text = format!("\n{heading}:\n");
    for Row { invocation, help, indent } in rows {
        let indent = *indent;
        let action_width = help_position.saturating_sub(indent + 2);
        let help_lines = text_wrap::wrap(&normalized(help), help_width);
        let indent_first = if help.is_empty() {
            text.push_str(&format!("{:indent$}{invocation}\n", ""));
            continue;
        } else if invocation.chars().count() <= action_width {
            text.push_str(&format!("{:indent$}{invocation:<action_width$}  ", ""));
            0
        } else {
            text.push_str(&format!("{:indent$}{invocation}\n", ""));
            help_position
        };
        for (index, line) in help_lines.iter().enumerate() {
            let line_indent = if index == 0 { indent_first } else { help_position };
            text.push_str(&format!("{:line_indent$}{line}\n", ""));
        }
    }
    text.push('\n');
    text
}
