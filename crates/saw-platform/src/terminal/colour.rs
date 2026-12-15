//! Decides how much colour a stream takes, as main's `utils.terminal` decides it.

use saw_utils::encodings::surrogate_text::SurrogateText;

use crate::env::{COLORTERM, Environment, TERM};

/// How much colour a stream takes, from none to full colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ColorLevel {
    None = 0,
    Ansi16 = 1,
    Ansi256 = 2,
    Truecolor = 3,
}

fn lowered(environment: &Environment, name: &str) -> SurrogateText {
    environment.trimmed_text(name).map_or_else(|| SurrogateText::from(""), |value| value.view().lowercase())
}

/// Decide how much colour a stream takes. Takes saw's environment and whether the stream is a
/// terminal. Returns the colour level.
pub fn color_level(environment: &Environment, on_a_terminal: bool) -> ColorLevel {
    if environment.no_color() {
        return ColorLevel::None;
    }
    let term = lowered(environment, TERM);
    if !environment.clicolor_force() && (!on_a_terminal || term.view().is("dumb") || environment.is_ci()) {
        return ColorLevel::None;
    }
    if lowered(environment, COLORTERM).view().is_one_of(&["truecolor", "24bit"]) {
        return ColorLevel::Truecolor;
    }
    if term.with_surrogates_replaced().contains("256") {
        return ColorLevel::Ansi256;
    }
    ColorLevel::Ansi16
}

/// Tell whether a stream takes any colour. Takes saw's environment and whether the stream is a
/// terminal. Returns the answer.
pub fn supports_color(environment: &Environment, on_a_terminal: bool) -> bool {
    color_level(environment, on_a_terminal) != ColorLevel::None
}
