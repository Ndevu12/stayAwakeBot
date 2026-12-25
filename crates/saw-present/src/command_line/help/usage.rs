//! Lays out a command's usage line as argparse does, wrapped to the terminal.

use super::names::{positional_name, value_name};
use crate::command_line::{Command, Count, Opt, Positional, Takes};

const USAGE_PREFIX: &str = "usage: ";

fn option_usage(option: &Opt, in_group: bool) -> String {
    let first = option.names.first().copied().unwrap_or_default();
    let part = if option.takes == Takes::Flag { first.to_string() } else { format!("{first} {}", value_name(option)) };
    if option.required || in_group { part } else { format!("[{part}]") }
}

fn positional_usage(positional: &Positional) -> String {
    let name = positional_name(positional);
    match positional.count {
        Count::One => name,
        Count::AnyNumber => format!("[{name} ...]"),
        Count::AtLeastOne => format!("{name} [{name} ...]"),
        Count::Rest => "...".to_string(),
    }
}

fn option_parts(command: &Command, options: &[Opt]) -> Vec<String> {
    let mut parts = Vec::new();
    let mut placed = vec![false; options.len()];
    for (index, option) in options.iter().enumerate() {
        if placed[index] {
            continue;
        }
        placed[index] = true;
        let Some(group) = command.exclusive.iter().find(|group| group.dests.contains(&option.dest)) else {
            parts.push(option_usage(option, false));
            continue;
        };
        let mut members = vec![index];
        for dest in group.dests {
            if let Some(other) = options.iter().position(|candidate| candidate.dest == *dest) {
                if !placed[other] {
                    placed[other] = true;
                    members.push(other);
                }
            }
        }
        if members.len() == 1 {
            parts.push(option_usage(option, group.required));
            continue;
        }
        let (open, close) = if group.required { ("(", ")") } else { ("[", "]") };
        let last = members.len() - 1;
        for (position, member) in members.iter().enumerate() {
            let mut part = option_usage(&options[*member], true);
            if position == 0 {
                part = format!("{open}{part}");
            }
            part.push_str(if position == last { close } else { " |" });
            parts.push(part);
        }
    }
    parts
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

pub(super) fn usage(command: &Command, options: &[Opt], prog: &str, width: usize) -> String {
    let option_parts = option_parts(command, options);
    let mut positional_parts: Vec<String> = command.positionals.iter().map(positional_usage).collect();
    if !command.subcommands.is_empty() {
        positional_parts.push(format!("{} ...", command.subcommand_metavar));
    }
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
