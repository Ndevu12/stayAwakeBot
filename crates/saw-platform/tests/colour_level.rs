//! The colour a stream takes follows main's precedence: `NO_COLOR` first, then `CLICOLOR_FORCE`
//! over the terminal, `TERM=dumb` and CI gates, then the level `COLORTERM` and `TERM` declare.

use std::collections::BTreeMap;

use saw_platform::env::Environment;
use saw_platform::terminal::{ColorLevel, color_level, supports_color};

fn environment(variables: &[(&str, &str)]) -> Environment {
    Environment::from_variables(variables.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect::<BTreeMap<_, _>>())
}

#[test]
fn no_color_wins_over_everything() {
    let forced = environment(&[("NO_COLOR", "1"), ("CLICOLOR_FORCE", "1"), ("COLORTERM", "truecolor")]);
    assert_eq!(color_level(&forced, true), ColorLevel::None);
    assert!(!supports_color(&forced, true));
}

#[test]
fn a_blank_no_color_is_unset() {
    assert_eq!(color_level(&environment(&[("NO_COLOR", " ")]), true), ColorLevel::Ansi16);
}

#[test]
fn a_pipe_dumb_terminal_or_ci_takes_no_colour_unless_forced() {
    assert_eq!(color_level(&environment(&[]), false), ColorLevel::None);
    assert_eq!(color_level(&environment(&[("TERM", " DUMB ")]), true), ColorLevel::None);
    assert_eq!(color_level(&environment(&[("CI", "true")]), true), ColorLevel::None);
    assert_eq!(color_level(&environment(&[("CI", "false")]), true), ColorLevel::Ansi16);
    assert_eq!(color_level(&environment(&[("CLICOLOR_FORCE", "yes"), ("TERM", "dumb")]), false), ColorLevel::Ansi16);
    assert_eq!(color_level(&environment(&[("CLICOLOR_FORCE", "off")]), false), ColorLevel::None);
}

#[test]
fn the_declared_level_is_read_from_colorterm_then_term() {
    assert_eq!(color_level(&environment(&[("COLORTERM", "24BIT"), ("TERM", "xterm-256color")]), true), ColorLevel::Truecolor);
    assert_eq!(color_level(&environment(&[("TERM", "XTERM-256COLOR")]), true), ColorLevel::Ansi256);
    assert_eq!(color_level(&environment(&[("TERM", "xterm")]), true), ColorLevel::Ansi16);
    assert!(ColorLevel::Truecolor > ColorLevel::Ansi256 && ColorLevel::Ansi16 > ColorLevel::None);
}

#[test]
fn force_color_leaves_a_pipe_plain() {
    assert_eq!(color_level(&environment(&[("FORCE_COLOR", "3")]), false), ColorLevel::None);
}
