//! `saw completion`: the command line it accepts and the shell-completion script it prints.

use std::io::{self, Write};

use saw_platform::env::Environment;
use saw_ui::live_output::Typewriter;

use crate::arguments::{Command, Count, Parsed, Positional};
use crate::commands::shared_options::{self, live_output_for};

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

/// Write the completion script for a shell that completes these command names.
pub fn completion_script(shell: &str, names: &[&str]) -> String {
    let joined = names.join(" ");
    match shell {
        "bash" => format!(
            "# saw bash completion — `eval \"$(saw completion bash)\"` or save to a completion dir\n\
             _saw_completion() {{\n  local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n  if [ \"$COMP_CWORD\" -eq 1 ]; then\n    \
             COMPREPLY=( $(compgen -W \"{joined}\" -- \"$cur\") )\n  fi\n}}\ncomplete -F _saw_completion saw stayawake"
        ),
        "zsh" => format!(
            "#compdef saw stayawake\n# saw zsh completion — save as _saw somewhere on your $fpath\n_saw() {{\n  \
             local -a verbs; verbs=({joined})\n  _arguments '1: :->cmd' '*::arg:->args'\n  \
             [[ $state == cmd ]] && _describe 'command' verbs\n}}\n_saw \"$@\""
        ),
        _ => ["saw", "stayawake"]
            .iter()
            .flat_map(|program| names.iter().map(move |name| format!("complete -c {program} -n '__fish_use_subcommand' -a {name}")))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

/// Print the completion script the command line's shell reads, completing every command this
/// build runs.
pub fn run(parsed: &Parsed, root: &Command, environment: &Environment, output_is_terminal: bool, out: &mut dyn Write) -> io::Result<u8> {
    let names: Vec<&str> = root.subcommands.iter().map(|command| command.name).collect();
    let script = completion_script(parsed.text("shell").unwrap_or_default(), &names);
    Typewriter::new(out, live_output_for(parsed, environment, output_is_terminal)).report(&script)?;
    Ok(0)
}
