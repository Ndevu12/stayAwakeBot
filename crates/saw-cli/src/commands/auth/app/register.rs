//! `saw auth app register`: the command line it accepts.

use crate::arguments::{Command, Opt};
use crate::commands::shared_options;

/// Return the `auth app register` command.
pub fn command() -> Command {
    Command {
        name: "register",
        help: Some("register + install a StayAwakeBot App via GitHub's manifest flow (stores credentials locally)"),
        description: "Register and install a new App through GitHub's browser manifest flow, storing the credentials locally at mode 0600. Idempotent: with an App already configured it mints no duplicate (App names are globally unique) and instead points you at installing that same App on more accounts and orgs.",
        examples: &[
            ("saw auth app register", "browser flow; credentials stay local"),
            ("saw auth app register --no-browser", "print the URL instead of opening it"),
            ("saw auth app register --replace", "force a brand-new App"),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
            Opt::value(&["--name"], "name", None, "App display name (default: StayAwakeBot)").defaulting_to("StayAwakeBot"),
            Opt::flag(&["--no-browser"], "no_browser", "print the local URL instead of opening a browser"),
            Opt::flag(&["--replace"], "replace", "register a brand-new App even if one is already configured locally (otherwise register is a no-op that points you at installing the existing App on more accounts/orgs)"),
        ],
        ..Command::default()
    }
}
