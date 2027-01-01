//! Writes the plain-English report as one HTML page: every value escaped, inline CSS only, no script
//! and nothing loaded from elsewhere.

use saw_utils::safe_text::html;

use super::story::{Block, Line, Section, Span};

const STYLE: &str = "body{font-family:system-ui,sans-serif;max-width:72rem;margin:2rem auto;padding:0 1rem;line-height:1.5;color:#1b1b1b}\
h1{font-size:1.6rem}h2{font-size:1.25rem;margin-top:2rem;border-bottom:1px solid #ddd}\
code{background:#f3f3f3;padding:0 .2rem;border-radius:3px;word-break:break-all}\
table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:.3rem .5rem;text-align:left;vertical-align:top}\
th{background:#f7f7f7}";

/// Write a titled report's sections into one standalone HTML page.
pub fn html_page(title: &str, sections: &[Section]) -> String {
    let mut page = format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n<title>{}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<h1>{}</h1>\n",
        html(title),
        html(title)
    );
    for section in sections {
        page.push_str(&format!("<h2>{}</h2>\n", html(&section.heading)));
        for block in &section.blocks {
            page.push_str(&block_html(block));
        }
    }
    page.push_str("</body>\n</html>\n");
    page
}

fn block_html(block: &Block) -> String {
    match block {
        Block::Paragraph(line) => format!("<p>{}</p>\n", line_html(line)),
        Block::Items(lines) => format!("<ul>\n{}</ul>\n", lines.iter().map(|line| format!("<li>{}</li>\n", line_html(line))).collect::<String>()),
        Block::Steps(lines) => format!("<ol>\n{}</ol>\n", lines.iter().map(|line| format!("<li>{}</li>\n", line_html(line))).collect::<String>()),
        Block::Table { header, rows } => {
            let head: String = header.iter().map(|name| format!("<th>{}</th>", html(name))).collect();
            let body: String = rows.iter().map(|row| format!("<tr>{}</tr>\n", row.iter().map(|cell| format!("<td>{}</td>", line_html(cell))).collect::<String>())).collect();
            format!("<table>\n<thead><tr>{head}</tr></thead>\n<tbody>\n{body}</tbody>\n</table>\n")
        }
    }
}

fn line_html(line: &Line) -> String {
    line.iter()
        .map(|span| match span {
            Span::Words(text) | Span::Prose(text) => html(text),
            Span::Value(text) => format!("<code>{}</code>", html(text)),
        })
        .collect()
}
