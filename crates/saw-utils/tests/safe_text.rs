use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::csv::writing::record;
use saw_utils::safe_text::{PLAIN_LIMIT, SHOWN_PATH_LIMIT, code, home_shown, html, on_one_line, plain, quoted, table_cell, without_control_characters};

fn text(value: &str) -> SurrogateText {
    SurrogateText::Text(value.to_string())
}

#[test]
fn plain_text_breaks_workflow_commands_and_line_ends() {
    assert_eq!(plain(&text("path ::error:: and ##[warning] here"), PLAIN_LIMIT), "path : :error: : and ##(warning] here");
    assert_eq!(plain(&text("\na b\u{2028}c\u{202e}\n"), PLAIN_LIMIT), "a b c");
    assert_eq!(plain(&text(":::"), PLAIN_LIMIT), ": ::");
    assert_eq!(plain(&text("\u{3000}\u{1c}x\u{a0}"), PLAIN_LIMIT), "x");
    assert_eq!(plain(&SurrogateText::CodePoints(vec![0x61, 0xdcff, 0x62]), PLAIN_LIMIT), "a b");
    assert_eq!(plain(&text(&"y".repeat(5000)), 40).chars().count(), 40);
}

#[test]
fn text_kept_on_one_line_loses_only_its_control_characters() {
    assert_eq!(on_one_line(&text("a::b \u{1b}[2J\nc")), text("a::b  [2J c"));
    assert_eq!(on_one_line(&SurrogateText::CodePoints(vec![0x61, 0xdcff, 0x7])), SurrogateText::CodePoints(vec![0x61, 0xdcff, 0x20]));
}

#[test]
fn a_path_under_the_home_folder_starts_with_a_tilde() {
    let home = text("/opt/home/someone/");
    assert_eq!(home_shown(&text("/opt/home/someone/dev/app"), &home, SHOWN_PATH_LIMIT), "~/dev/app");
    assert_eq!(home_shown(&text("/opt/home/someone"), &home, SHOWN_PATH_LIMIT), "~");
    assert_eq!(home_shown(&text("/opt/home/someoneelse/app"), &home, SHOWN_PATH_LIMIT), "/opt/home/someoneelse/app");
    assert_eq!(home_shown(&text("/srv/app"), &home, SHOWN_PATH_LIMIT), "/srv/app");
    assert_eq!(home_shown(&text("/srv/app"), &text("/"), SHOWN_PATH_LIMIT), "~/srv/app");
}

#[test]
fn markdown_code_keeps_its_span_and_a_table_cell_keeps_its_columns() {
    assert_eq!(code(&text("a`b\nc"), PLAIN_LIMIT), "`aʼb c`");
    assert_eq!(table_cell(&text("x|y"), PLAIN_LIMIT), "`x\\|y`");
    assert_eq!(quoted(&text(" ::x "), PLAIN_LIMIT), "`: :x`");
}

#[test]
fn one_rule_drops_c0_del_c1_and_bidi_controls_from_terminal_html_and_csv_text() {
    let hostile = "a\u{1b}]0;PWNED\u{7}\u{1b}[2J\u{7f}b\u{9b}31m\u{202e}c\u{2066}d\u{200e}\u{2029}\te";
    assert_eq!(without_control_characters(hostile), "a]0;PWNED[2Jb31mcd\te");
    assert_eq!(html(hostile), "a]0;PWNED[2Jb31mcd\te");
    assert_eq!(record(&[hostile]), "a]0;PWNED[2Jb31mcd\te\r\n");
}
