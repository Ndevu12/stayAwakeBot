//! A report fits the screen when it has no more lines than the screen shows. The pager command is the
//! one the environment names, else `less -R`.

use saw_ui::paging::{DEFAULT_PAGER, fits_the_screen, pager_command};

#[test]
fn a_report_fits_a_screen_of_as_many_lines_or_more() {
    assert!(fits_the_screen("one\ntwo\nthree\n", 4));
    assert!(!fits_the_screen("one\ntwo\nthree\n", 3));
    assert!(fits_the_screen("one", 1));
}

#[test]
fn the_named_pager_wins_and_less_showing_colour_stands_in_for_none() {
    assert_eq!(pager_command(Some("my-pager --flag".to_string())), "my-pager --flag");
    assert_eq!(pager_command(None), DEFAULT_PAGER);
    assert_eq!(DEFAULT_PAGER, "less -R");
}
