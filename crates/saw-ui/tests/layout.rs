use saw_ui::icons::{DETAIL, INFO};
use saw_ui::palette::severity_colour;
use saw_ui::{LINE, block, marked_list, paint, rule, wrap};

#[test]
fn a_long_path_keeps_a_line_to_itself_whole() {
    let path = "~/.config/a/very-long/path/that-never-breaks.js";
    assert_eq!(wrap(&format!("see {path} now"), 20, 2, None), vec!["  see".to_string(), format!("  {path}"), "  now".to_string()]);
    assert!(wrap("", 20, 0, None).is_empty());
}

#[test]
fn text_that_starts_with_an_icon_is_moved_out_of_the_icon_column() {
    let lines = block(&format!("aaaaaaaaaaaaaaaaaaaaaaaaaa {DETAIL} fix  advice"), 2, 20, &format!("{INFO} "), None, false);
    assert_eq!(lines[0], format!("  {INFO} aaaaaaaaaaaaaaaaaaaaaaaaaa"));
    assert_eq!(lines[1], format!("     {DETAIL} fix  advice"));
}

#[test]
fn numbers_line_up_past_nine_and_colour_goes_on_after_wrapping() {
    let items: Vec<String> = (0..10).map(|n| format!("item {n}")).collect();
    let refs: Vec<&str> = items.iter().map(String::as_str).collect();
    let lines = marked_list(&refs, true, 0, 80, 1, None, false);
    assert_eq!((lines[0].as_str(), lines[9].as_str()), (" 1. item 0", "10. item 9"));
    let painted = marked_list(&["x"], false, 0, 80, 1, severity_colour("high"), true);
    assert_eq!(painted, vec![format!("{}x", paint(&format!("{INFO} "), severity_colour("high"), true))]);
    assert_eq!(paint("x", Some(""), true), "x");
    assert_eq!(rule(3, LINE), LINE.repeat(3));
}
