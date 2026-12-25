//! `saw intro`: the command line it accepts, the tour it prints and the welcome bare `saw` prints.

use std::io::{self, Write};

use saw_model::release::RELEASE;
use saw_platform::env::Environment;
use saw_platform::terminal::color_level;
use saw_present::banner::{render_intro, render_welcome};
use saw_ui::live_output::Typewriter;

use crate::arguments::{Command, Parsed};
use crate::commands::shared_options::{self, live_output_for};

/// Return the `intro` command.
pub fn command() -> Command {
    Command {
        name: "intro",
        aliases: &["welcome"],
        help: Some("a 60-second tour of saw"),
        description: "A branded tour: what saw is, the four verbs, why it is safe to run, and how to gate CI. It runs no scan and touches nothing. Bare `saw` prints the shorter welcome; the full command list is always at `saw -h`.",
        examples: &[
            ("saw", "the short welcome banner"),
            ("saw intro", "the fuller tour"),
            ("saw intro | cat", "plain text — colour drops when piped"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
        ],
        ..Command::default()
    }
}

/// Print the tour, typed out when live output is on and painted when the output takes colour.
pub fn run(parsed: &Parsed, environment: &Environment, output_is_terminal: bool, out: &mut dyn Write) -> io::Result<u8> {
    let tour = render_intro(color_level(environment, output_is_terminal), RELEASE);
    Typewriter::new(out, live_output_for(parsed, environment, output_is_terminal)).write(&tour)?;
    Ok(0)
}

/// Print the welcome bare `saw` prints, painted when the output takes colour.
pub fn welcome(environment: &Environment, output_is_terminal: bool, out: &mut dyn Write) -> io::Result<u8> {
    out.write_all(render_welcome(color_level(environment, output_is_terminal), RELEASE).as_bytes())?;
    out.flush()?;
    Ok(0)
}
