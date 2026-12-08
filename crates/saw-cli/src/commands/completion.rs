//! `saw completion`: the command line it accepts.

use crate::arguments::{Command, Count, Positional};
use crate::commands::shared_options;

/// Return the `completion` command.
pub fn command() -> Command {
    Command {
        name: "completion",
        aliases: &["comp"],
        help: Some("emit a shell-completion script"),
        description: "Print a shell-completion script for `saw` and `stayawake` on stdout. Source it, or save it where your shell looks for completions — nothing is installed for you.",
        examples: &[
            ("saw completion bash > /etc/bash_completion.d/saw", ""),
            ("saw completion zsh  > \"${fpath[1]}/_saw\"", ""),
            ("saw completion fish > ~/.config/fish/completions/saw.fish", ""),
        ],
        options: vec![
            shared_options::stream(),
            shared_options::no_stream(),
        ],
        positionals: vec![Positional::new("shell", Count::One).choosing(&["bash", "zsh", "fish"])],
        ..Command::default()
    }
}
