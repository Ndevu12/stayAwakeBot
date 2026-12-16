//! A terminal report taller than the screen goes to the pager PAGER names, `less -R` when it names
//! none. A report that fits the screen, or one the pager did not take, is written by saw itself.

use std::cell::RefCell;
use std::collections::BTreeMap;

use saw_platform::env::Environment;
use saw_platform::programs::pager::Pager;
use saw_present::scan_output::delivery::{Paging, page};

/// A pager that keeps what it was handed and gives the answer it holds.
struct Kept {
    takes: bool,
    handed: RefCell<Vec<(String, String)>>,
}

impl Pager for Kept {
    fn took(&self, command: &str, text: &str) -> bool {
        self.handed.borrow_mut().push((command.to_string(), text.to_string()));
        self.takes
    }
}

fn environment(variables: &[(&str, &str)]) -> Environment {
    Environment::from_variables(variables.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect::<BTreeMap<_, _>>())
}

/// Page a text in an environment through a pager that takes it or not. Gives what saw wrote and what the pager was handed.
fn paged(text: &str, variables: &[(&str, &str)], takes: bool) -> (String, Vec<(String, String)>) {
    let pager = Kept { takes, handed: RefCell::new(Vec::new()) };
    let environment = environment(variables);
    let mut out = Vec::new();
    page(text, &Paging { environment: &environment, pager: &pager }, &mut out).unwrap();
    (String::from_utf8(out).unwrap(), pager.handed.into_inner())
}

const FOUR_LINES: &str = "one\ntwo\nthree\n";

#[test]
fn a_report_that_fits_the_screen_is_written_and_never_paged() {
    for lines in ["4", "40"] {
        let (written, handed) = paged(FOUR_LINES, &[("LINES", lines), ("PAGER", "my-pager")], true);
        assert_eq!(written, FOUR_LINES);
        assert!(handed.is_empty());
    }
}

#[test]
fn a_report_taller_than_the_screen_goes_to_the_pager_and_is_not_written_again() {
    let (written, handed) = paged(FOUR_LINES, &[("LINES", "3"), ("PAGER", "  my-pager --flag 'two words'  ")], true);
    assert_eq!(written, "");
    assert_eq!(handed, [("my-pager --flag 'two words'".to_string(), FOUR_LINES.to_string())]);
}

#[test]
fn a_report_the_pager_did_not_take_is_written_by_saw() {
    let (written, handed) = paged(FOUR_LINES, &[("LINES", "3"), ("PAGER", "my-pager")], false);
    assert_eq!(written, FOUR_LINES);
    assert_eq!(handed.len(), 1);
}

#[test]
fn a_pager_named_by_no_one_or_a_blank_is_less_showing_colour() {
    for variables in [vec![("LINES", "3")], vec![("LINES", "3"), ("PAGER", " \t ")]] {
        let (_, handed) = paged(FOUR_LINES, &variables, true);
        assert_eq!(handed[0].0, "less -R");
    }
}

#[test]
fn an_empty_report_writes_nothing_and_starts_no_pager() {
    let (written, handed) = paged("", &[("LINES", "1")], true);
    assert_eq!(written, "");
    assert!(handed.is_empty());
}
