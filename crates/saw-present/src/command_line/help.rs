//! Renders a command's help as Python's argparse prints it.

use super::{help_option, Command, Count, Opt, Positional, Takes};
use crate::text_wrap;

const INDENT: usize = 2;
const MAX_HELP_POSITION: usize = 24;
const USAGE_PREFIX: &str = "usage: ";

/// Render a command's help. Takes the command, its program name as usage shows it, and the
/// terminal's columns. Returns the help text.
pub fn render(command: &Command, prog: &str, columns: usize) -> String {
    let width = columns.saturating_sub(2);
    let options: Vec<Opt> = std::iter::once(help_option()).chain(command.options.iter().cloned()).collect();
    let mut blocks = vec![usage(&options, &command.positionals, prog, width)];
    if !command.description.is_empty() {
        blocks.push(format!("{}\n\n", text_wrap::fill(&normalized(command.description), width.max(11), "", "")));
    }
    let invocations: Vec<(String, &str)> = command
        .positionals
        .iter()
        .map(|positional| (positional.metavar.to_string(), positional.help))
        .chain(options.iter().map(|option| (option_invocation(option), option.help)))
        .collect();
    let longest = invocations.iter().map(|(invocation, _)| invocation.chars().count() + INDENT).max().unwrap_or(0);
    let help_position = (longest + 2).min(MAX_HELP_POSITION.min(width.saturating_sub(20).max(INDENT * 2)));
    let (positional_rows, option_rows) = invocations.split_at(command.positionals.len());
    blocks.push(section("positional arguments", positional_rows, help_position, width));
    blocks.push(section("options", option_rows, help_position, width));
    if !command.examples.is_empty() {
        blocks.push(format!("{}\n\n", examples(command.examples)));
    }
    let mut help = blocks.concat();
    while help.contains("\n\n\n") {
        help = help.replace("\n\n\n", "\n\n");
    }
    format!("{}\n", help.trim_matches('\n'))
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

fn value_name(option: &Opt) -> String {
    match option.metavar {
        Some(metavar) => metavar.to_string(),
        None if !option.choices.is_empty() => format!("{{{}}}", option.choices.join(",")),
        None => option.dest.to_uppercase(),
    }
}

fn option_invocation(option: &Opt) -> String {
    let names = [option.short, option.long].into_iter().flatten().collect::<Vec<_>>().join(", ");
    if option.takes == Takes::Flag { names } else { format!("{names} {}", value_name(option)) }
}

fn option_usage(option: &Opt) -> String {
    let first = option.short.or(option.long).unwrap_or_default();
    if option.takes == Takes::Flag { format!("[{first}]") } else { format!("[{first} {}]", value_name(option)) }
}

fn positional_usage(positional: &Positional) -> String {
    match positional.count {
        Count::One => positional.metavar.to_string(),
        Count::AnyNumber => format!("[{} ...]", positional.metavar),
    }
}

fn lines_of(parts: &[String], indent: &str, text_width: usize, after_prefix: Option<usize>) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line: Vec<&str> = Vec::new();
    let mut length = after_prefix.unwrap_or(indent.len()) as isize - 1;
    for part in parts {
        let part_length = part.chars().count() as isize;
        if length + 1 + part_length > text_width as isize && !line.is_empty() {
            lines.push(format!("{indent}{}", line.join(" ")));
            line.clear();
            length = indent.len() as isize - 1;
        }
        line.push(part);
        length += part_length + 1;
    }
    if !line.is_empty() {
        lines.push(format!("{indent}{}", line.join(" ")));
    }
    if after_prefix.is_some() {
        if let Some(first) = lines.first_mut() {
            *first = first[indent.len()..].to_string();
        }
    }
    lines
}

fn usage(options: &[Opt], positionals: &[Positional], prog: &str, width: usize) -> String {
    let option_parts: Vec<String> = options.iter().map(option_usage).collect();
    let positional_parts: Vec<String> = positionals.iter().map(positional_usage).collect();
    let all: Vec<String> = option_parts.iter().chain(&positional_parts).cloned().collect();
    let one_line = std::iter::once(prog.to_string()).chain(all.iter().cloned()).collect::<Vec<_>>().join(" ");
    if USAGE_PREFIX.len() + one_line.chars().count() <= width {
        return format!("{USAGE_PREFIX}{one_line}\n\n");
    }
    let prog_parts = |parts: &[String]| std::iter::once(prog.to_string()).chain(parts.iter().cloned()).collect::<Vec<_>>();
    let lines = if (USAGE_PREFIX.len() + prog.chars().count()) as f64 <= 0.75 * width as f64 {
        let indent = " ".repeat(USAGE_PREFIX.len() + prog.chars().count() + 1);
        if !option_parts.is_empty() {
            let mut lines = lines_of(&prog_parts(&option_parts), &indent, width, Some(USAGE_PREFIX.len()));
            lines.extend(lines_of(&positional_parts, &indent, width, None));
            lines
        } else if !positional_parts.is_empty() {
            lines_of(&prog_parts(&positional_parts), &indent, width, Some(USAGE_PREFIX.len()))
        } else {
            vec![prog.to_string()]
        }
    } else {
        let indent = " ".repeat(USAGE_PREFIX.len());
        let mut lines = lines_of(&all, &indent, width, None);
        if lines.len() > 1 {
            lines = lines_of(&option_parts, &indent, width, None);
            lines.extend(lines_of(&positional_parts, &indent, width, None));
        }
        std::iter::once(prog.to_string()).chain(lines).collect()
    };
    format!("{USAGE_PREFIX}{}\n\n", lines.join("\n"))
}

fn section(heading: &str, rows: &[(String, &str)], help_position: usize, width: usize) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let help_width = width.saturating_sub(help_position).max(11);
    let action_width = help_position.saturating_sub(INDENT + 2);
    let mut text = format!("\n{heading}:\n");
    for (invocation, help) in rows {
        let help_lines = text_wrap::wrap(&normalized(help), help_width);
        let indent_first = if help_lines.is_empty() {
            text.push_str(&format!("{:INDENT$}{invocation}\n", ""));
            continue;
        } else if invocation.chars().count() <= action_width {
            text.push_str(&format!("{:INDENT$}{invocation:<action_width$}  ", ""));
            0
        } else {
            text.push_str(&format!("{:INDENT$}{invocation}\n", ""));
            help_position
        };
        for (index, line) in help_lines.iter().enumerate() {
            let indent = if index == 0 { indent_first } else { help_position };
            text.push_str(&format!("{:indent$}{line}\n", ""));
        }
    }
    text.push('\n');
    text
}
