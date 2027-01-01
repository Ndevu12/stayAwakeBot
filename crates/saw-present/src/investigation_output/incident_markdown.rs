//! Writes the plain-English report as Markdown, every value from the evidence in a code span.

use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{SHOWN_PATH_LIMIT, code, on_one_line, table_cell};

use super::story::{Block, Line, Section, Span};

/// Write a titled report's sections as Markdown.
pub fn markdown(title: &str, sections: &[Section]) -> String {
    let mut text = format!("# {}\n", escaped_prose(title));
    for section in sections {
        text.push_str(&format!("\n## {}\n", escaped_prose(&section.heading)));
        for block in &section.blocks {
            text.push('\n');
            text.push_str(&block_markdown(block));
        }
    }
    text
}

fn block_markdown(block: &Block) -> String {
    match block {
        Block::Paragraph(line) => format!("{}\n", line_markdown(line, false)),
        Block::Items(lines) => lines.iter().map(|line| format!("- {}\n", line_markdown(line, false))).collect(),
        Block::Steps(lines) => lines.iter().enumerate().map(|(at, line)| format!("{}. [ ] {}\n", at + 1, line_markdown(line, false))).collect(),
        Block::Table { header, rows } => {
            let mut text = format!("| {} |\n|{}\n", header.join(" | "), "---|".repeat(header.len()));
            for row in rows {
                let cells: Vec<String> = row.iter().map(|cell| line_markdown(cell, true)).collect();
                text.push_str(&format!("| {} |\n", cells.join(" | ")));
            }
            text
        }
    }
}

fn line_markdown(line: &Line, in_table: bool) -> String {
    line.iter()
        .map(|span| match span {
            Span::Words(text) if in_table => markup_free(text).replace('|', "\\|"),
            Span::Words(text) => markup_free(text),
            Span::Prose(text) => escaped_prose(text),
            Span::Value(text) if in_table => table_cell(&SurrogateText::from(text.as_str()), SHOWN_PATH_LIMIT),
            Span::Value(text) => code(&SurrogateText::from(text.as_str()), SHOWN_PATH_LIMIT),
        })
        .collect()
}

/// Give saw's own words with the characters that would start HTML escaped.
fn markup_free(text: &str) -> String {
    text.replace('&', "\\&").replace('<', "\\<").replace('>', "\\>")
}

/// Write prose from the evidence on one line, each character Markdown or HTML would read as markup escaped.
fn escaped_prose(text: &str) -> String {
    let flat = on_one_line(&SurrogateText::from(text)).with_surrogates_escaped();
    let mut escaped = String::with_capacity(flat.len());
    for ch in flat.chars() {
        if matches!(ch, '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '#' | '!' | '(' | ')' | '~' | '&') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}
