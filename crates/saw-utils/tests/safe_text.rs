use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::safe_text::{PLAIN_LIMIT, SHOWN_PATH_LIMIT, code, home_shown, plain, quoted, table_cell};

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
